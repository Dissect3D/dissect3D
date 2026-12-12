//! Verified handoff from submission validation to the Store.
//!
//! The admission validator may construct the candidate after validation.
//! The Store receives only its immutable facts and retains the input pins
//! through the reply, including if the requesting caller has gone away.

pub(crate) mod admission;
pub(crate) mod verified;
