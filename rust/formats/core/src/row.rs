use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::{ConsentId, DeviceId, GrantId, KeyId, OwnerId, SessionId, StoreError, Tenant, UnixTime, UserId};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Value {
    Null,
    Int(i64),
    Text(String),
    Blob(#[serde(with = "crate::encoding::serde_b64")] Vec<u8>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Int,
    Text,
    Blob,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Column {
    pub name: &'static str,
    pub kind: Kind,
    pub null: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Index {
    /// One column, or more in the order of the index.
    pub columns: &'static [&'static str],
    pub unique: bool,
}

impl Index {
    /// The part of its name after the table: the columns, joined by `_`.
    pub fn suffix(&self) -> String {
        self.columns.join("_")
    }
}

#[derive(PartialEq, Eq, Debug)]
pub struct Table {
    pub name: &'static str,
    pub columns: &'static [Column],
    /// Number of leading columns that are the primary key.
    pub key: usize,
    pub indexes: &'static [Index],
}

impl Table {
    pub fn position(&self, column: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == column)
    }
}

pub trait Field: Sized {
    const KIND: Kind;
    const NULL: bool = false;

    fn store(self) -> Value;
    fn load(value: Value) -> Result<Self, StoreError>;
}

impl<F: Field> Field for Option<F> {
    const KIND: Kind = F::KIND;
    const NULL: bool = true;

    fn store(self) -> Value {
        self.map_or(Value::Null, F::store)
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Null => Ok(None),
            v => F::load(v).map(Some),
        }
    }
}

impl Field for String {
    const KIND: Kind = Kind::Text;

    fn store(self) -> Value {
        Value::Text(self)
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Text(t) => Ok(t),
            _ => Err(StoreError),
        }
    }
}

impl Field for OwnerId {
    const KIND: Kind = Kind::Text;

    fn store(self) -> Value {
        Value::Text(self.as_str().into())
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Text(t) => Self::parse(&t).ok_or(StoreError),
            _ => Err(StoreError),
        }
    }
}

impl Field for Vec<u8> {
    const KIND: Kind = Kind::Blob;

    fn store(self) -> Value {
        Value::Blob(self)
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Blob(b) => Ok(b),
            _ => Err(StoreError),
        }
    }
}

impl<const N: usize> Field for [u8; N] {
    const KIND: Kind = Kind::Blob;

    fn store(self) -> Value {
        Value::Blob(self.into())
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        Vec::load(value)?.try_into().map_err(|_| StoreError)
    }
}

impl Field for u64 {
    const KIND: Kind = Kind::Int;

    fn store(self) -> Value {
        Value::Int(i64::try_from(self).unwrap_or(i64::MAX))
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Int(n) => Self::try_from(n).map_err(|_| StoreError),
            _ => Err(StoreError),
        }
    }
}

impl Field for u32 {
    const KIND: Kind = Kind::Int;

    fn store(self) -> Value {
        Value::Int(self.into())
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        u64::load(value).and_then(|n| Self::try_from(n).map_err(|_| StoreError))
    }
}

impl Field for bool {
    const KIND: Kind = Kind::Int;

    fn store(self) -> Value {
        Value::Int(self.into())
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Int(n @ 0..=1) => Ok(n == 1),
            _ => Err(StoreError),
        }
    }
}

impl Field for UnixTime {
    const KIND: Kind = Kind::Int;

    fn store(self) -> Value {
        self.0.store()
    }

    fn load(value: Value) -> Result<Self, StoreError> {
        u64::load(value).map(Self)
    }
}

macro_rules! id_fields {
    ($($t:ty),*) => {$(
        impl Field for $t {
            const KIND: Kind = Kind::Blob;

            fn store(self) -> Value {
                self.0.store()
            }

            fn load(value: Value) -> Result<Self, StoreError> {
                Field::load(value).map(Self)
            }
        }
    )*};
}

id_fields!(UserId, DeviceId, SessionId, GrantId, KeyId, ConsentId, Tenant);

/// A fixed set of texts.
#[macro_export]
macro_rules! text_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $name { $($variant),* }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),* }
            }
        }

        impl $crate::row::Field for $name {
            const KIND: $crate::row::Kind = $crate::row::Kind::Text;

            fn store(self) -> $crate::row::Value {
                $crate::row::Value::Text(self.as_str().into())
            }

            fn load(value: $crate::row::Value) -> Result<Self, $crate::StoreError> {
                match value {
                    $($crate::row::Value::Text(t) if t == $text => Ok(Self::$variant),)*
                    _ => Err($crate::StoreError),
                }
            }
        }
    };
}

pub trait Row: Sized + Clone {
    const TABLE: &'static Table;

    fn into_values(self) -> Vec<Value>;
    fn from_values(values: Vec<Value>) -> Result<Self, StoreError>;
    fn key(&self) -> Vec<Value>;
}

/// The columns of one index in [`table!`]: `name`, or `(first, second)`.
#[doc(hidden)]
#[macro_export]
macro_rules! index_columns {
    (($($c:ident),+)) => { &[$(stringify!($c)),+] };
    ($c:ident) => { &[stringify!($c)] };
}

/// Declares a table and its row.
#[macro_export]
macro_rules! table {
    ($(#[$m:meta])* $row:ident = $table:literal, unique($($u:ident),*), index($($i:tt),*) {
        key { $($(#[$km:meta])* $k:ident: $kt:ty),+ $(,)? }
        $($(#[$cm:meta])* $c:ident: $ct:ty,)*
    }) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Debug)]
        pub struct $row {
            $($(#[$km])* pub $k: $kt,)+
            $($(#[$cm])* pub $c: $ct,)*
        }

        impl $crate::row::Row for $row {
            const TABLE: &'static $crate::row::Table = &$crate::row::Table {
                name: $table,
                columns: &[
                    $($crate::row::Column {
                        name: stringify!($k),
                        kind: <$kt as $crate::row::Field>::KIND,
                        null: false,
                    },)+
                    $($crate::row::Column {
                        name: stringify!($c),
                        kind: <$ct as $crate::row::Field>::KIND,
                        null: <$ct as $crate::row::Field>::NULL,
                    },)*
                ],
                key: [$(stringify!($k)),+].len(),
                indexes: &[
                    $($crate::row::Index { columns: &[stringify!($u)], unique: true },)*
                    $($crate::row::Index { columns: $crate::index_columns!($i), unique: false },)*
                ],
            };

            fn into_values(self) -> alloc::vec::Vec<$crate::row::Value> {
                alloc::vec![
                    $($crate::row::Field::store(self.$k),)+
                    $($crate::row::Field::store(self.$c),)*
                ]
            }

            fn from_values(values: alloc::vec::Vec<$crate::row::Value>) -> Result<Self, $crate::StoreError> {
                let mut values = values.into_iter();
                let row = Self {
                    $($k: $crate::row::Field::load(values.next().ok_or($crate::StoreError)?)?,)+
                    $($c: $crate::row::Field::load(values.next().ok_or($crate::StoreError)?)?,)*
                };
                if values.next().is_some() { Err($crate::StoreError) } else { Ok(row) }
            }

            fn key(&self) -> alloc::vec::Vec<$crate::row::Value> {
                alloc::vec![$($crate::row::Field::store(self.$k.clone()),)+]
            }
        }
    };
}
