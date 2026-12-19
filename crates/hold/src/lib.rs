//! The holder: parent of the containers of one copy. It keeps their output, exit codes and
//! restarts, so that the agent can be killed and replaced at any time.
//!
//! The library is what the agent shares with it: the plan, the messages, the log format and the
//! low-level start of a container.
pub mod logs;
pub mod plan;
pub mod runtime;
pub mod supervise;
