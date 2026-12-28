//! Applications: what people sign in to, and who may.
//!
//! The server lets only enabled platform operators read or change them. Changes that can hand
//! somebody access also need a recent sign-in, which the pages ask for when the server says so.

pub(crate) mod client;
pub(crate) use permesi_web::applications_types as types;
