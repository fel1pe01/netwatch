//! The averages of the hours, which are what the trends look at, for a test that writes the
//! samples by itself.

use sqlx::SqlitePool;

/// Takes them from the samples that there are, as the migration does.
pub async fn refill(pool: &SqlitePool) {
    let migration = include_str!("../../migrations/20261231000001_snmp_hours.sql");
    let empty = "DELETE FROM snmp_interface_hours; DELETE FROM snmp_device_hours;";
    let mut tx = pool.begin().await.unwrap();
    for sql in [empty, migration] {
        sqlx::raw_sql(sql).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();
}
