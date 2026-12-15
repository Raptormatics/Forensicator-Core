-- A shortcut to a file over 2 GB overflowed the 32-bit column.
ALTER TABLE "lnk_entries" ALTER COLUMN "file_size" SET DATA TYPE BIGINT;
