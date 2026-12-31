//! What the sending side remembers of a transfer that did not finish (docs/04, "Partial files").

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tradr_core::{DeviceId, ItemId, OfferItem, TransferId};

struct Unfinished {
    transfer_id: TransferId,
    items: Vec<OfferItem>,
    confirmed: HashSet<ItemId>,
}

/// The last unfinished transfer to each device, kept in memory only.
///
/// Offering the same files again under the same `transfer_id` is what lets the
/// receiver find its partial files, so an entry matches only identical content.
#[derive(Default)]
pub struct UnfinishedSends(Mutex<HashMap<DeviceId, Unfinished>>);

impl UnfinishedSends {
    /// Answers the id to offer `items` under and which of them `peer` already confirmed.
    pub fn open(
        &self,
        peer: DeviceId,
        items: &[OfferItem],
        new_id: TransferId,
    ) -> (TransferId, HashSet<ItemId>) {
        let mut sends = self.lock();
        if let Some(known) = sends.get(&peer)
            && known.items == items
        {
            return (known.transfer_id, known.confirmed.clone());
        }
        sends.insert(
            peer,
            Unfinished {
                transfer_id: new_id,
                items: items.to_vec(),
                confirmed: HashSet::new(),
            },
        );
        (new_id, HashSet::new())
    }

    /// Records that `peer` verified and placed one item.
    pub fn confirm(&self, peer: DeviceId, transfer_id: TransferId, item_id: ItemId) {
        if let Some(known) = self.lock().get_mut(&peer)
            && known.transfer_id == transfer_id
        {
            known.confirmed.insert(item_id);
        }
    }

    /// Forgets a finished transfer, so sending the same files again starts afresh.
    pub fn finish(&self, peer: DeviceId, transfer_id: TransferId) {
        let mut sends = self.lock();
        if sends
            .get(&peer)
            .is_some_and(|known| known.transfer_id == transfer_id)
        {
            sends.remove(&peer);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<DeviceId, Unfinished>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tradr_core::{ContentHash, RelPath};

    fn device(n: u8) -> DeviceId {
        DeviceId::from_bytes(&[n; 16]).expect("device id")
    }

    fn transfer(n: u8) -> TransferId {
        format!("017f22e2-79b0-7cc3-98c4-dc0c0c0739{n:02x}")
            .parse()
            .expect("transfer id")
    }

    fn item(id: &str, name: &str, size: u64, hash: u8) -> OfferItem {
        OfferItem::new(
            ItemId::new(id).expect("item id"),
            RelPath::new(name).expect("path"),
            size,
            ContentHash::from_bytes([hash; 32]),
        )
        .expect("item")
    }

    #[test]
    fn the_same_files_to_the_same_device_keep_their_id_and_confirmations() {
        let sends = UnfinishedSends::default();
        let items = [item("item_1", "a", 1, 1), item("item_2", "b", 2, 2)];
        assert_eq!(
            sends.open(device(1), &items, transfer(1)),
            (transfer(1), HashSet::new())
        );
        sends.confirm(device(1), transfer(1), *items[0].item_id());
        assert_eq!(
            sends.open(device(1), &items, transfer(2)),
            (transfer(1), HashSet::from([*items[0].item_id()]))
        );
    }

    #[test]
    fn any_difference_in_the_files_or_the_device_starts_afresh() {
        let first = [item("item_1", "a", 1, 1)];
        let others = [
            vec![item("item_1", "renamed", 1, 1)],
            vec![item("item_1", "a", 2, 1)],
            vec![item("item_1", "a", 1, 2)],
            vec![item("item_1", "a", 1, 1), item("item_2", "b", 2, 2)],
        ];
        for other in others {
            let sends = UnfinishedSends::default();
            sends.open(device(1), &first, transfer(1));
            sends.confirm(device(1), transfer(1), *first[0].item_id());
            assert_eq!(
                sends.open(device(1), &other, transfer(2)),
                (transfer(2), HashSet::new())
            );
        }
        let sends = UnfinishedSends::default();
        sends.open(device(1), &first, transfer(1));
        assert_eq!(sends.open(device(2), &first, transfer(2)).0, transfer(2));
        assert_eq!(sends.open(device(1), &first, transfer(3)).0, transfer(1));
    }

    #[test]
    fn a_finished_transfer_is_forgotten_and_a_replaced_one_changes_nothing() {
        let sends = UnfinishedSends::default();
        let items = [item("item_1", "a", 1, 1)];
        sends.open(device(1), &items, transfer(1));
        sends.finish(device(1), transfer(9));
        sends.confirm(device(1), transfer(9), *items[0].item_id());
        assert_eq!(
            sends.open(device(1), &items, transfer(2)),
            (transfer(1), HashSet::new())
        );
        sends.finish(device(1), transfer(1));
        assert_eq!(sends.open(device(1), &items, transfer(3)).0, transfer(3));
    }
}
