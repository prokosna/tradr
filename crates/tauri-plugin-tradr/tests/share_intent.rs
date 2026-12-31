//! Integration tests for share intent payloads (WI-M2-002).

use tradr_app::share::{ShareIntent, SharedFilePayload, SharedFiles};

#[test]
fn deserialize_share_intent_with_cached_file() {
    let json = r#"{
        "files": [
            {
                "name": "photo.jpg",
                "size": 1048576,
                "cachePath": "/data/user/0/com.tradr.app/cache/shared_incoming/share_123_photo.jpg",
                "fd": null
            }
        ]
    }"#;

    let parsed: ShareIntent = serde_json::from_str(json).expect("valid share intent");
    assert_eq!(parsed.files.len(), 1);

    let file = &parsed.files[0];
    assert_eq!(file.name, "photo.jpg");
    assert_eq!(file.size, 1048576);
    assert_eq!(
        file.cache_path.as_deref(),
        Some("/data/user/0/com.tradr.app/cache/shared_incoming/share_123_photo.jpg")
    );
    assert_eq!(file.fd, None);
}

#[test]
fn deserialize_share_intent_with_detached_fd() {
    let json = r#"{
        "files": [
            {
                "name": "large_movie.mp4",
                "size": 104857600,
                "cachePath": null,
                "fd": 42
            }
        ]
    }"#;

    let parsed: ShareIntent = serde_json::from_str(json).expect("valid share intent");
    assert_eq!(parsed.files.len(), 1);

    let file = &parsed.files[0];
    assert_eq!(file.name, "large_movie.mp4");
    assert_eq!(file.size, 104857600);
    assert_eq!(file.cache_path, None);
    assert_eq!(file.fd, Some(42));
}

#[test]
fn deserialize_share_intent_with_multiple_mixed_files() {
    let json = r#"{
        "files": [
            {
                "name": "doc.pdf",
                "size": 524288,
                "cachePath": "/cache/doc.pdf",
                "fd": null
            },
            {
                "name": "archive.zip",
                "size": 100000000,
                "cachePath": null,
                "fd": 7
            }
        ]
    }"#;

    let parsed: ShareIntent = serde_json::from_str(json).expect("valid share intent");
    assert_eq!(parsed.files.len(), 2);
    assert_eq!(
        parsed.files[0].cache_path.as_deref(),
        Some("/cache/doc.pdf")
    );
    assert_eq!(parsed.files[0].fd, None);
    assert_eq!(parsed.files[1].cache_path, None);
    assert_eq!(parsed.files[1].fd, Some(7));
}

#[test]
fn serialize_round_trip_shared_file_payload() {
    let payload = SharedFilePayload {
        name: "test.dat".to_string(),
        size: 999,
        cache_path: Some("/tmp/test.dat".to_string()),
        fd: None,
        adopted_id: None,
    };
    let serialized = serde_json::to_string(&payload).expect("serialize");
    let deserialized: SharedFilePayload = serde_json::from_str(&serialized).expect("deserialize");
    assert_eq!(payload, deserialized);
}

#[test]
fn deserialize_pick_files_to_send_response_with_mixed_files() {
    use tradr_app::share::PickFilesToSendResponse;

    let json = r#"{
        "files": [
            {
                "name": "photo.jpg",
                "size": 1048576,
                "cachePath": "/data/user/0/com.tradr.app/cache/shared_incoming/uuid/photo.jpg",
                "fd": null
            },
            {
                "name": "large_movie.mp4",
                "size": 104857600,
                "cachePath": null,
                "fd": 42
            }
        ]
    }"#;

    let parsed: PickFilesToSendResponse = serde_json::from_str(json).expect("valid response");
    assert_eq!(parsed.files.len(), 2);

    let first = &parsed.files[0];
    assert_eq!(first.name, "photo.jpg");
    assert_eq!(first.size, 1048576);
    assert_eq!(
        first.cache_path.as_deref(),
        Some("/data/user/0/com.tradr.app/cache/shared_incoming/uuid/photo.jpg")
    );
    assert_eq!(first.fd, None);

    let second = &parsed.files[1];
    assert_eq!(second.name, "large_movie.mp4");
    assert_eq!(second.size, 104857600);
    assert_eq!(second.cache_path, None);
    assert_eq!(second.fd, Some(42));
}

#[test]
fn deserialize_pick_files_to_send_response_when_empty() {
    use tradr_app::share::PickFilesToSendResponse;

    let empty_array_json = r#"{"files":[]}"#;
    let parsed: PickFilesToSendResponse =
        serde_json::from_str(empty_array_json).expect("valid response");
    assert!(parsed.files.is_empty());

    let empty_obj_json = r#"{}"#;
    let parsed_empty: PickFilesToSendResponse =
        serde_json::from_str(empty_obj_json).expect("valid response");
    assert!(parsed_empty.files.is_empty());
}

#[test]
fn shares_wait_until_asked_for_and_are_handed_over_once() {
    let file = |name: &str| SharedFilePayload {
        name: name.to_string(),
        size: 1,
        cache_path: None,
        fd: None,
        adopted_id: Some(format!("adopted-{name}")),
    };
    let shared = SharedFiles::default();
    assert!(shared.take().is_empty());

    shared.add(vec![file("a"), file("b")]);
    shared.add(vec![file("c")]);

    assert_eq!(shared.take(), vec![file("a"), file("b"), file("c")]);
    assert!(shared.take().is_empty());
}
