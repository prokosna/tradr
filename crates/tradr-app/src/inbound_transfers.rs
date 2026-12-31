//! Keeps one session per incoming transfer, the newest (docs/04, "Partial files").

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tradr_core::{BoxFuture, DeviceId, RecvStream, SendStream, TransferId, TransportError};

type Key = (DeviceId, TransferId);

#[derive(Clone)]
struct Slot {
    newest: Arc<watch::Sender<u64>>,
    turn: Arc<Semaphore>,
}

/// The transfers being received now.
///
/// A receiver learns of a dead link only at the idle timeout, so a retry can arrive while the
/// first session still holds the partial file. The retry takes the transfer over.
#[derive(Default)]
pub struct InboundTransfers(Mutex<HashMap<Key, Slot>>);

impl InboundTransfers {
    /// Takes `transfer_id` over from any older session, once that one has let go of its files.
    pub async fn claim(
        &self,
        peer: DeviceId,
        transfer_id: TransferId,
    ) -> Result<InboundClaim<'_>, TransportError> {
        let key = (peer, transfer_id);
        let (slot, number) = {
            let mut slots = self.lock();
            let slot = slots
                .entry(key)
                .or_insert_with(|| Slot {
                    newest: Arc::new(watch::Sender::new(0)),
                    turn: Arc::new(Semaphore::new(1)),
                })
                .clone();
            let mut number = 0;
            slot.newest.send_modify(|newest| {
                *newest += 1;
                number = *newest;
            });
            (slot, number)
        };
        let mut claim = InboundClaim {
            transfers: self,
            key,
            number,
            newest: slot.newest.subscribe(),
            turn: None,
        };
        // Turns come in order, so a retry already overtaken would otherwise get one first.
        let turn = tokio::select! {
            biased;
            () = claim.superseded() => return Err(TransportError::Closed),
            turn = slot.turn.acquire_owned() => turn,
        };
        claim.turn = Some(turn.map_err(|_| TransportError::Closed)?);
        Ok(claim)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Slot>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The right to write one transfer's partial files.
pub struct InboundClaim<'a> {
    transfers: &'a InboundTransfers,
    key: Key,
    number: u64,
    newest: watch::Receiver<u64>,
    turn: Option<OwnedSemaphorePermit>,
}

impl InboundClaim<'_> {
    /// Resolves once a newer session has claimed the same transfer.
    pub async fn superseded(&self) {
        let mut newest = self.newest.clone();
        // The slot outlives its claims, so a closed channel means nobody newer can come.
        if newest.wait_for(|n| *n > self.number).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Wraps a stream so that waiting on it ends when this claim is superseded.
    pub fn guard<'s>(&'s self, inner: &'s mut dyn RecvStream) -> GuardedRecv<'s> {
        GuardedRecv { claim: self, inner }
    }

    /// Like [`guard`](Self::guard), for the sending half.
    pub fn guard_send<'s>(&'s self, inner: &'s mut dyn SendStream) -> GuardedSend<'s> {
        GuardedSend { claim: self, inner }
    }

    async fn until_superseded<T>(
        &self,
        io: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        tokio::select! {
            biased;
            () = self.superseded() => Err(TransportError::Closed),
            done = io => done,
        }
    }
}

impl Drop for InboundClaim<'_> {
    fn drop(&mut self) {
        let mut slots = self.transfers.lock();
        self.turn = None;
        // Every holder and waiter keeps the semaphore alive, so one reference is the map's own.
        if slots
            .get(&self.key)
            .is_some_and(|slot| Arc::strong_count(&slot.turn) == 1)
        {
            slots.remove(&self.key);
        }
    }
}

/// A receive stream that reads as closed once its claim is superseded.
pub struct GuardedRecv<'s> {
    claim: &'s InboundClaim<'s>,
    inner: &'s mut dyn RecvStream,
}

impl RecvStream for GuardedRecv<'_> {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, TransportError>> {
        Box::pin(self.claim.until_superseded(self.inner.read(buf)))
    }
}

/// A send stream that fails as closed once its claim is superseded.
pub struct GuardedSend<'s> {
    claim: &'s InboundClaim<'s>,
    inner: &'s mut dyn SendStream,
}

impl SendStream for GuardedSend<'_> {
    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(self.claim.until_superseded(self.inner.write_all(buf)))
    }

    fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(self.claim.until_superseded(self.inner.finish()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    fn device(n: u8) -> DeviceId {
        DeviceId::from_bytes(&[n; 16]).expect("device id")
    }

    fn transfer() -> TransferId {
        "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
            .parse()
            .expect("transfer id")
    }

    #[tokio::test]
    async fn a_newer_claim_supersedes_the_older_and_waits_for_it_to_let_go() {
        let transfers = InboundTransfers::default();
        let first = transfers.claim(device(1), transfer()).await.expect("claim");
        assert!(first.superseded().now_or_never().is_none());

        let mut second = Box::pin(transfers.claim(device(1), transfer()));
        assert!(second.as_mut().now_or_never().is_none());
        assert!(first.superseded().now_or_never().is_some());

        drop(first);
        let second = second.await.expect("claim");
        assert!(second.superseded().now_or_never().is_none());
        drop(second);
        assert!(
            transfers.lock().is_empty(),
            "a finished transfer is forgotten"
        );
    }

    #[tokio::test]
    async fn another_device_cannot_supersede_a_transfer_by_naming_its_id() {
        let transfers = InboundTransfers::default();
        let first = transfers.claim(device(1), transfer()).await.expect("claim");
        let other = transfers.claim(device(2), transfer()).await.expect("claim");
        assert!(first.superseded().now_or_never().is_none());
        assert!(other.superseded().now_or_never().is_none());
    }

    #[tokio::test]
    async fn a_claim_abandoned_while_waiting_leaves_nothing_behind() {
        let transfers = InboundTransfers::default();
        let first = transfers.claim(device(1), transfer()).await.expect("claim");
        let mut second = Box::pin(transfers.claim(device(1), transfer()));
        assert!(second.as_mut().now_or_never().is_none());
        drop(second);
        drop(first);
        assert!(transfers.lock().is_empty());
    }

    #[tokio::test]
    async fn a_claim_superseded_while_waiting_gives_up_before_its_turn() {
        let transfers = InboundTransfers::default();
        let first = transfers.claim(device(1), transfer()).await.expect("claim");
        let mut second = Box::pin(transfers.claim(device(1), transfer()));
        assert!(second.as_mut().now_or_never().is_none());
        let mut third = Box::pin(transfers.claim(device(1), transfer()));
        assert!(third.as_mut().now_or_never().is_none());

        assert!(matches!(
            second.as_mut().now_or_never(),
            Some(Err(TransportError::Closed))
        ));
        drop(first);
        assert!(third.await.is_ok());
        assert!(transfers.lock().is_empty());
    }

    struct Stuck;

    impl SendStream for Stuck {
        fn write_all<'a>(&'a mut self, _: &'a [u8]) -> BoxFuture<'a, Result<(), TransportError>> {
            Box::pin(std::future::pending())
        }
        fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TransportError>> {
            Box::pin(std::future::pending())
        }
    }

    // A dead link stops acknowledging, so a write can wait as long as a read.
    #[tokio::test]
    async fn a_write_stuck_on_the_dead_link_ends_when_superseded() {
        let transfers = InboundTransfers::default();
        let first = transfers.claim(device(1), transfer()).await.expect("claim");
        let mut stuck = Stuck;
        let mut guarded = first.guard_send(&mut stuck);
        assert!(guarded.write_all(b"x").now_or_never().is_none());

        let mut second = Box::pin(transfers.claim(device(1), transfer()));
        assert!(second.as_mut().now_or_never().is_none());
        for ended in [
            guarded.write_all(b"x").now_or_never(),
            guarded.finish().now_or_never(),
        ] {
            assert!(matches!(ended, Some(Err(TransportError::Closed))));
        }
    }
}
