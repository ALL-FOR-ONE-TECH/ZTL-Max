use actix_web::{web, HttpRequest, HttpResponse};
use actix_ws::Message;
use futures_util::StreamExt;
use log::info;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};
use uuid::Uuid;

pub struct CallRoom {
    pub peers: [Option<mpsc::Sender<String>>; 2],
    pub created_at: Instant,
    pub last_activity: Instant,
    pub is_private: bool,
    pub password: Option<String>,
    pub peer_names: [Option<String>; 2],
}

pub type RoomMap = Arc<RwLock<HashMap<String, CallRoom>>>;

pub fn new_room_map() -> RoomMap {
    Arc::new(RwLock::new(HashMap::new()))
}

pub fn create_room_id() -> String {
    format!("call-{}", &Uuid::new_v4().to_string()[..8])
}

pub async fn ws_call_handler(
    req: HttpRequest,
    body: web::Payload,
    room_id: web::Path<String>,
    rooms: web::Data<RoomMap>,
) -> Result<HttpResponse, actix_web::Error> {
    let (response, mut session, mut stream) = actix_ws::handle(&req, body)?;
    let room_id = room_id.into_inner();
    let rooms = rooms.get_ref().clone();

    actix_web::rt::spawn(async move {
        let (tx, rx) = mpsc::channel::<String>(8);
        let mut my_slot: Option<usize> = None;
        let mut authenticated = false;

        tokio::pin!(stream);

        // Defer slot assignment until client sends a valid "join" message
        while let Some(msg_res) = stream.next().await {
            match msg_res {
                Ok(Message::Text(text)) => {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                        if val["type"] == "join" {
                            let name = val["name"].as_str().unwrap_or("Guest").to_string();
                            let password = val["password"].as_str().map(|s| s.to_string());

                            let mut map = rooms.write().await;
                            if let Some(room) = map.get_mut(&room_id) {
                                // Check password if room is private
                                if room.is_private {
                                    if let Some(ref expected_pwd) = room.password {
                                        if password.as_ref() != Some(expected_pwd) {
                                            let _ = session.text(r#"{"type":"error", "message":"Incorrect password"}"#).await;
                                            return;
                                        }
                                    }
                                }

                                // Find empty slot
                                for i in 0..2 {
                                    if room.peers[i].is_none() {
                                        room.peers[i] = Some(tx.clone());
                                        my_slot = Some(i);
                                        room.peer_names[i] = Some(name.clone());
                                        break;
                                    }
                                }

                                if my_slot.is_none() {
                                    let _ = session.text(r#"{"type":"error", "message":"Room is full"}"#).await;
                                    return;
                                }

                                authenticated = true;
                                room.last_activity = Instant::now();

                                let other = (my_slot.unwrap() + 1) % 2;
                                let response_msg = serde_json::json!({
                                    "type": "joined",
                                    "slot": my_slot.unwrap(),
                                    "peerNames": [
                                        room.peer_names[0].clone(),
                                        room.peer_names[1].clone()
                                    ]
                                }).to_string();
                                let _ = session.text(response_msg).await;

                                // Notify the other peer if connected
                                if let Some(ref other_tx) = room.peers[other] {
                                    let notify_msg = serde_json::json!({
                                        "type": "peer-joined",
                                        "name": name.clone(),
                                        "slot": my_slot.unwrap()
                                    }).to_string();
                                    let _ = other_tx.send(notify_msg).await;
                                }
                                break;
                            } else {
                                let _ = session.text(r#"{"type":"error", "message":"Room does not exist"}"#).await;
                                return;
                            }
                        }
                    }
                    let _ = session.text(r#"{"type":"error", "message":"Invalid join request"}"#).await;
                    return;
                }
                Ok(Message::Ping(bytes)) => {
                    let _ = session.pong(&bytes).await;
                }
                Ok(Message::Close(_)) => return,
                _ => {}
            }
        }

        if !authenticated || my_slot.is_none() {
            return;
        }

        // Process message stream after authentication
        let mut rx = rx;
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    match msg {
                        Some(text) => {
                            if session.text(text).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                msg = stream.next() => {
                    match msg {
                        Some(Ok(Message::Text(text))) => {
                            let mut map = rooms.write().await;
                            if let Some(room) = map.get_mut(&room_id) {
                                if let Some(my) = my_slot {
                                    let other = (my + 1) % 2;
                                    if let Some(ref other_tx) = room.peers[other] {
                                        let _ = other_tx.send(text.to_string()).await;
                                    }
                                }
                                room.last_activity = Instant::now();
                            }
                        }
                        Some(Ok(Message::Ping(bytes))) => {
                            let _ = session.pong(&bytes).await;
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        _ => {}
                    }
                }
            }
        }

        // Cleanup on disconnect
        let mut map = rooms.write().await;
        if let Some(room) = map.get_mut(&room_id) {
            if let Some(slot) = my_slot {
                room.peers[slot] = None;
                room.peer_names[slot] = None;
                let other = (slot + 1) % 2;
                if let Some(ref other_tx) = room.peers[other] {
                    let notify_msg = serde_json::json!({
                        "type": "peer-left",
                        "slot": slot
                    }).to_string();
                    let _ = other_tx.send(notify_msg).await;
                }
            }
            if room.peers.iter().all(|p| p.is_none()) {
                map.remove(&room_id);
            }
        }
    });

    Ok(response)
}

pub async fn room_janitor(rooms: RoomMap) {
    let mut interval = tokio::time::interval(Duration::from_secs(300));
    loop {
        interval.tick().await;
        let mut map = rooms.write().await;
        let before = map.len();
        map.retain(|_, room| {
            room.peers.iter().any(|p| p.is_some())
                || room.last_activity.elapsed() < Duration::from_secs(1800)
        });
        let removed = before - map.len();
        if removed > 0 {
            info!("Room janitor: removed {} stale room(s)", removed);
        }
    }
}
