//! What the functions of a program do with the values they get, for passes that follow a value
//! from one function into the next.

mod facts;
mod program;

pub(crate) use facts::{collect, Call, Facts, Node, Place, Target, Value, FOLLOWED};
pub(crate) use program::Program;
