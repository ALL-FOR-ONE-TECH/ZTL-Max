use actix_web::{web, HttpResponse, post};
use askama::Template;
use crate::mobile_calls::call_signaling::{create_room_id, RoomMap, CallRoom};
use std::time::Instant;
use serde::Deserialize;

#[derive(Template)]
#[template(path = "call.html")]
pub struct CallTemplate {
    pub room_id: String,
    pub turn_url: Option<String>,
    pub turn_username: Option<String>,
    pub turn_credential: Option<String>,
    pub is_private: bool,
    pub room_exists: bool,
}

pub async fn call_room(
    path: web::Path<String>,
    rooms: web::Data<RoomMap>,
    config: web::Data<std::sync::Arc<crate::core::config::Config>>,
) -> HttpResponse {
    let room_id = path.into_inner();

    // BUG-C2 FIX: Auto-create the room if the host is the first to visit the URL.
    // Previously rooms had to be pre-created via POST /api/call/create.
    // Now: first visitor (host) gets slot 0 automatically.
    {
        let mut rooms_map = rooms.write().await;
        if !rooms_map.contains_key(&room_id) {
            rooms_map.insert(room_id.clone(), CallRoom {
                peers: [None, None],
                created_at: Instant::now(),
                last_activity: Instant::now(),
                is_private: false,
                password: None,
                peer_names: [None, None],
            });
            log::info!("Auto-created call room: {}", room_id);
        }
    }

    let rooms_map = rooms.read().await;
    let (room_exists, is_private) = if let Some(room) = rooms_map.get(&room_id) {
        (true, room.is_private)
    } else {
        (false, false)
    };

    let template = CallTemplate {
        room_id,
        turn_url: config.turn_url.clone(),
        turn_username: config.turn_username.clone(),
        turn_credential: config.turn_credential.clone(),
        is_private,
        room_exists,
    };
    match template.render() {
        Ok(body) => HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(body),
        Err(e) => {
            log::error!("CallTemplate render failed: {:?}", e);
            HttpResponse::InternalServerError().finish()
        }
    }
}


pub async fn new_call() -> HttpResponse {
    let room_id = create_room_id();
    HttpResponse::Found()
        .append_header(("Location", format!("/call/{}", room_id)))
        .finish()
}

#[derive(Deserialize)]
pub struct CreateRoomRequest {
    pub room_id: String,
    pub is_private: bool,
    pub password: Option<String>,
}

#[post("/api/call/create")]
pub async fn create_room_api(
    req: web::Json<CreateRoomRequest>,
    rooms: web::Data<RoomMap>,
) -> HttpResponse {
    let mut map = rooms.write().await;
    if map.contains_key(&req.room_id) {
        return HttpResponse::BadRequest().body("Room already exists");
    }
    if map.len() >= 100 {
        return HttpResponse::BadRequest().body("Server room limit reached");
    }
    map.insert(req.room_id.clone(), CallRoom {
        peers: [None, None],
        created_at: Instant::now(),
        last_activity: Instant::now(),
        is_private: req.is_private,
        password: req.password.clone(),
        peer_names: [None, None],
    });
    HttpResponse::Ok().finish()
}
