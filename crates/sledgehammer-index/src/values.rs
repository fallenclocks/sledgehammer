//! What the functions of a program do with the values they get, for passes that follow a value
//! from one function into the next.

mod facts;
mod program;

pub(crate) use facts::{
    collect, Access, Call, Facts, Kind, Node, Place, Target, Use, Value, FOLLOWED,
};
pub(crate) use program::{Layout, Program};
