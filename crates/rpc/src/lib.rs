//! The core's methods as a `concord_message` service: dispatch from the registry and
//! `core.hello`.

mod dispatch;
mod server;

pub use concord_message::{
    Incoming, MessageChannel, MessageReader, MessageWriter, SendError, ServerConfig,
    error_response, notification,
};
pub use server::Server;
