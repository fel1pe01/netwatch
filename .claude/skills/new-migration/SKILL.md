---
name: new-migration
description: Cómo añadir o cambiar el esquema de SQLite de netwatch con sqlx sin perder datos ni impedir el arranque. Úsala antes de escribir un archivo en migrations/, añadir o quitar una columna, crear una tabla o un índice, o rehacer una tabla.
---

# Migración nueva

Las migraciones van embebidas en el binario y se aplican solas al arrancar (`Storage::connect_with_options`).
Un fallo aquí deja sin servicio a quien actualiza, y un borrado no avisa.

## Reglas

1. **Archivo nuevo, siempre.** sqlx guarda el hash de cada migración aplicada: si editas una que ya está en
   git, el servicio no arranca (`migration N was previously applied but has been modified`). Lo vigila un test,
   que pide añadir la nueva a su lista: `sha384sum migrations/<archivo> >> tests/fixtures/migrations.sha384`.
2. **Nombre:** `AAAAMMDDNNNNNN_descripcion.sql`, con un número mayor que el del último archivo de
   `migrations/`.
3. **Comentario inicial** en inglés con el porqué, como en las demás.
4. **No hay vuelta atrás sin backup.** El binario anterior no arranca con una base ya migrada, aunque solo se
   haya añadido una columna (`previously applied but is missing in the resolved migrations`). Volver exige
   restaurar la copia; si el cambio borra o transforma datos, dilo en `docs/OPERATIONS.md`.
5. **Mejor añadir que rehacer.** Rehacer una tabla es la operación peligrosa (abajo).

## Qué se puede hacer en su sitio

| Cambio | SQL |
|---|---|
| Columna nueva | `ALTER TABLE t ADD COLUMN c TEXT;` Admite nulos o lleva un `DEFAULT` constante; con `NOT NULL`, el `DEFAULT` es obligatorio |
| Renombrar | `ALTER TABLE t RENAME COLUMN a TO b;` |
| Quitar una columna | `ALTER TABLE t DROP COLUMN c;` Falla si está en un índice, una clave o un `CHECK` |
| Índice | `CREATE INDEX IF NOT EXISTS …`; primero las columnas de igualdad y después la del rango |
| Cambiar un tipo, una clave o un `CHECK` | No existe: hay que rehacer la tabla |

## Rehacer una tabla: la trampa

sqlx ejecuta cada migración en una transacción y con las claves foráneas activadas. En ese contexto,
`DROP TABLE` sobre una tabla padre **borra en cascada las filas de las hijas**, y la migración termina bien.
`PRAGMA foreign_keys = OFF` dentro de una transacción no hace nada, y `defer_foreign_keys` tampoco lo evita.
Hoy son padres `devices` y `topology_nodes`.

El archivo tiene que empezar por `-- no-transaction`, sin nada delante:

```sql
-- no-transaction
-- Why this table is rebuilt.
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;
DROP TABLE IF EXISTS devices_new;
CREATE TABLE devices_new (
    id TEXT PRIMARY KEY
    -- every column, key and CHECK, written out: CREATE TABLE … AS SELECT loses them
);
INSERT INTO devices_new (id) SELECT id FROM devices;
DROP TABLE devices;
ALTER TABLE devices_new RENAME TO devices;
-- recreate here every index and trigger of the old table
COMMIT;
PRAGMA foreign_keys = ON;
```

- Sin el último `PRAGMA`, esa conexión vuelve al pool con las claves foráneas desactivadas.
- Sin transacción de sqlx, un corte justo después del `COMMIT` hace que la migración se repita en el
  siguiente arranque: tiene que dar el mismo resultado si se ejecuta dos veces.

## Tablas que crecen

Si se añaden filas con el tiempo, la tabla necesita un borrado periódico en `src/retention.rs` y un índice por
la columna de fecha que lo filtra. Un test de ese archivo falla con cada tabla nueva hasta que se dice si crece o
no. Las fechas se guardan como texto RFC 3339 en UTC y se comparan como texto: escríbelas y fíltralas con el mismo
formato.

## Antes de darla por terminada

1. Un test que aplique las migraciones anteriores, inserte filas (también en las tablas hijas), aplique la
   nueva y compruebe que siguen ahí. `tests/persistence_tests.rs` tiene un ejemplo con la migración inicial.
2. `./scripts/backup_restore_drill.sh`.
3. `docs/ARCHITECTURE.md` y, si cambia lo que devuelve la API, `docs/API.md`.
4. Pasa el subagente `sqlite-reviewer`.
