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
        let (tx, rx) = mpsc::channel::<String>(64); // 64-message buffer — was 8, caused backpressure drops
        let mut my_slot: Option<usize> = None;
        let mut authenticated = false;

        tokio::pin!(stream);

        // --- Pre-auth phase: wait up to 30s for a valid "join" message ---
        // BUG-C1 FIX: loop instead of returning on bad frames;
        // any non-join message is silently ignored until a valid join arrives or timeout fires.
        let join_result = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match stream.next().await {
                    Some(Ok(Message::Text(text))) => {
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
                                                return Err("Incorrect password".to_string());
                                            }
                                        }
                                    }

                                    // Find empty slot
                                    let mut slot_found = false;
                                    for i in 0..2 {
                                        if room.peers[i].is_none() {
                                            room.peers[i] = Some(tx.clone());
                                            my_slot = Some(i);
                                            room.peer_names[i] = Some(name.clone());
                                            slot_found = true;
                                            break;
                                        }
                                    }

                                    if !slot_found {
                                        return Err("Room is full".to_string());
                                    }

                                    room.last_activity = Instant::now();
                                    return Ok((name, my_slot.unwrap(), [
                                        room.peer_names[0].clone(),
                                        room.peer_names[1].clone(),
                                    ]));
                                } else {
                                    return Err("Room does not exist".to_string());
                                }
                            }
                            // Not a join message — silently ignore and keep waiting
                        }
                        // Invalid JSON — silently ignore and keep waiting
                    }
                    Some(Ok(Message::Ping(bytes))) => {
                        // Respond to ping during pre-auth as well
                        let _ = session.pong(&bytes).await;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Err("Client disconnected before joining".to_string());
                    }
                    _ => { /* ignore binary / other frames */ }
                }
            }
        }).await;

        match join_result {
            Ok(Ok((name, slot, peer_names))) => {
                // Send joined confirmation
                let response_msg = serde_json::json!({
                    "type": "joined",
                    "slot": slot,
                    "peerNames": peer_names
                }).to_string();
                let _ = session.text(response_msg).await;

                // Notify the other peer if connected
                {
                    let map = rooms.read().await;
                    if let Some(room) = map.get(&room_id) {
                        let other = (slot + 1) % 2;
                        if let Some(ref other_tx) = room.peers[other] {
                            let notify_msg = serde_json::json!({
                                "type": "peer-joined",
                                "name": name,
                                "slot": slot
                            }).to_string();
                            let _ = other_tx.send(notify_msg).await;
                        }
                    }
                }

                authenticated = true;
            }
            Ok(Err(reason)) => {
                let err_msg = serde_json::json!({"type": "error", "message": reason}).to_string();
                let _ = session.text(err_msg).await;
                return;
            }
            Err(_timeout) => {
                let _ = session.text(r#"{"type":"error","message":"Join timeout"}"#).await;
                return;
            }
        }

        if !authenticated || my_slot.is_none() {
            return;
        }

        // SAFETY: my_slot is always Some here — the is_none() guard at line 150
        // returns early before reaching this point. Use expect with context.
        let my_slot = my_slot.expect("my_slot invariant violated — should have returned above");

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
                            // Use read lock for relay — no need to mutate, just read sender
                            let map = rooms.read().await;
                            if let Some(room) = map.get(&room_id) {
                                let other = (my_slot + 1) % 2;
                                if let Some(ref other_tx) = room.peers[other] {
                                    let _ = other_tx.send(text.to_string()).await;
                                }
                            }
                            drop(map);
                            // Update last_activity separately with write lock only when needed
                            let mut map = rooms.write().await;
                            if let Some(room) = map.get_mut(&room_id) {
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
            room.peers[my_slot] = None;
            room.peer_names[my_slot] = None;
            let other = (my_slot + 1) % 2;
            if let Some(ref other_tx) = room.peers[other] {
                let notify_msg = serde_json::json!({
                    "type": "peer-left",
                    "slot": my_slot
                }).to_string();
                let _ = other_tx.send(notify_msg).await;
            }
        }
        if let Some(room) = map.get(&room_id) {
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
            let any_peer = room.peers.iter().any(|p| p.is_some());
            let both_joined_ever = room.peer_names.iter().any(|n| n.is_some());
            let elapsed = room.last_activity.elapsed();

            // BUG-C5 FIX: Remove rooms where:
            // - no peers connected at all (stale)
            // - OR: only 1 peer ever joined and >5 min has passed (caller hung up waiting)
            // - OR: inactive for >30 min regardless
            if !any_peer {
                return false; // all disconnected, clean up
            }
            if !both_joined_ever && elapsed > Duration::from_secs(300) {
                return false; // host waiting >5 min, no guest joined
            }
            elapsed < Duration::from_secs(1800) // 30 min max inactivity
        });
        let removed = before - map.len();
        if removed > 0 {
            info!("Room janitor: removed {} stale room(s)", removed);
        }
    }
}
