//! Memberships: who may enter a tenant, with the application's own columns.

use alloc::vec::Vec;

use crate::row::{Field, Row, Table, Value};
use crate::rows::{MemberState, Membership};
use crate::store::Query;
use crate::{Code, Ctx, Error, Reader, StoreError, Stored, Tenant, UserId};

/// The memberships table as a handler reads it: the library's columns, then the application's.
///
/// Declare it with [`member_columns!`](crate::member_columns). `()` reads no columns of the application.
pub trait Columns: Sized + Send + Sync + 'static {
    const TABLE: &'static Table;

    /// The application's values, after the library's three.
    fn from_values(values: Vec<Value>) -> Result<Self, StoreError>;
}

impl Columns for () {
    const TABLE: &'static Table = Membership::TABLE;

    fn from_values(_: Vec<Value>) -> Result<Self, StoreError> {
        Ok(())
    }
}

/// A membership with the application's columns.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Member<C> {
    pub tenant: Tenant,
    pub user: UserId,
    pub state: MemberState,
    pub columns: C,
}

/// The membership of `user` in `tenant`, with the application's columns. It can be suspended: check [`Member::state`].
pub async fn read<C: Columns>(reader: &impl Reader, tenant: Tenant, user: UserId) -> Result<Option<Member<C>>, Error> {
    let query =
        Query { table: C::TABLE, column: "user", value: user.store(), descending: false, after: None, limit: 100_000 };
    let tenant_value = tenant.store();
    for (values, _) in reader.find_raw(&query).await? {
        if values.first() == Some(&tenant_value) {
            let mut rest = values.into_iter().skip(2);
            let state = MemberState::load(rest.next().ok_or(StoreError)?)?;
            return Ok(Some(Member { tenant, user, state, columns: C::from_values(rest.collect())? }));
        }
    }
    Ok(None)
}

/// The active membership of `user` in the tenant of `ctx`. `None` in the root tenant, which has no memberships.
pub async fn active(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<Option<Stored<Membership>>, Error> {
    if ctx.tenant == Tenant::ROOT {
        return Ok(None);
    }
    let found = reader.get::<Membership>(&[ctx.tenant.store(), user.store()]).await?;
    match found {
        Some(m) if m.row.state == MemberState::Active => Ok(Some(m)),
        _ => Err(Code::NotFound.into()),
    }
}

/// Declares the application's own columns of the memberships table. Each one needs a default in the database.
///
/// ```
/// auth_chad_core::member_columns! {
///     pub struct Role { role: String, seat: Option<u32> }
/// }
/// ```
#[macro_export]
macro_rules! member_columns {
    ($(#[$m:meta])* $vis:vis struct $name:ident { $($(#[$cm:meta])* $c:ident: $ct:ty),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Debug)]
        $vis struct $name {
            $($(#[$cm])* pub $c: $ct,)*
        }

        impl $crate::member::Columns for $name {
            const TABLE: &'static $crate::row::Table = &$crate::row::Table {
                name: "memberships",
                columns: &[
                    $crate::row::Column { name: "tenant", kind: $crate::row::Kind::Blob, null: false },
                    $crate::row::Column { name: "user", kind: $crate::row::Kind::Blob, null: false },
                    $crate::row::Column { name: "state", kind: $crate::row::Kind::Text, null: false },
                    $($crate::row::Column {
                        name: stringify!($c),
                        kind: <$ct as $crate::row::Field>::KIND,
                        null: <$ct as $crate::row::Field>::NULL,
                    },)*
                ],
                key: 2,
                indexes: &[],
            };

            #[allow(unused_mut, unused_variables)]
            fn from_values(values: $crate::__private::Vec<$crate::row::Value>) -> Result<Self, $crate::StoreError> {
                let mut values = values.into_iter();
                let row = Self { $($c: $crate::row::Field::load(values.next().ok_or($crate::StoreError)?)?,)* };
                if values.next().is_some() { Err($crate::StoreError) } else { Ok(row) }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use crate::row::Kind;

    crate::member_columns! {
        struct Role { role: alloc::string::String, seat: Option<u32> }
    }

    #[test]
    fn columns_follow_the_library_columns() {
        let lib: Vec<_> = Membership::TABLE.columns.iter().map(|c| (c.name, c.kind, c.null)).collect();
        let own: Vec<_> = Role::TABLE.columns.iter().map(|c| (c.name, c.kind, c.null)).collect();
        assert_eq!(own.get(..3), Some(lib.as_slice()));
        assert_eq!(own.get(3..), Some([("role", Kind::Text, false), ("seat", Kind::Int, true)].as_slice()));
        assert_eq!((Role::TABLE.name, Role::TABLE.key), (Membership::TABLE.name, Membership::TABLE.key));
        let got = Role::from_values(alloc::vec![Value::Text("owner".into()), Value::Null]);
        assert_eq!(got, Ok(Role { role: "owner".into(), seat: None }));
        assert_eq!(Role::from_values(alloc::vec![Value::Int(1), Value::Null]), Err(StoreError));
        assert_eq!(Role::from_values(alloc::vec![Value::Text("a".into())]), Err(StoreError));
    }
}
