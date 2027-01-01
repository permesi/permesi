//! Machines: programs that sign in by themselves.
//!
//! Flow Overview: an operator adds a machine, gives it permissions that the application defines and
//! puts its secret into the settings of the program. What gives a machine more needs a recent
//! sign-in, which the pages ask for when the server says so; stopping never does.

pub(crate) mod client;
pub(crate) use permesi_web::machines as types;
