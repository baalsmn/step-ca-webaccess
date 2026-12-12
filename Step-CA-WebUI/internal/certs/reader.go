package certs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	badgerv2 "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// NewReader returns a Reader for the given step-ca database type.
//
// Badger and BBolt hold an exclusive lock while step-ca runs, so for those the
// reader copies the database directory to a private temporary snapshot and
// opens the copy. The mounted CA database is never opened or written.
// SQL backends are queried directly; use a read-only database account.
func NewReader(dbType, dataSource, dbName string) (Reader, error) {
	switch dbType {
	case "badgerv2", "badger", "badgerv1", "bbolt":
		if _, err := os.Stat(dataSource); err != nil {
			return nil, fmt.Errorf("step-ca database %q: %w", dataSource, err)
		}
		return &snapshotReader{dbType: dbType, src: dataSource}, nil
	case "mysql", "postgresql":
		return &nosqlReader{driver: dbType, dsn: dataSource, dbName: dbName}, nil
	default:
		return nil, fmt.Errorf("unsupported step-ca database type %q", dbType)
	}
}

type snapshotReader struct {
	dbType string
	src    string
}

func (s *snapshotReader) ReadBuckets(buckets ...[]byte) (map[string][]Entry, error) {
	tmp, err := os.MkdirTemp("", "stepca-snapshot-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	if s.dbType == "bbolt" {
		// dataSource is a single file for bbolt.
		dst := filepath.Join(tmp, "db")
		if err := copyFile(s.src, dst); err != nil {
			return nil, fmt.Errorf("snapshot step-ca database: %w", err)
		}
		return readNoSQL("bbolt", dst, nil, buckets)
	}
	if err := copyDir(s.src, tmp); err != nil {
		return nil, fmt.Errorf("snapshot step-ca database: %w", err)
	}
	if s.dbType == "badgerv2" {
		return readBadgerV2(tmp, buckets)
	}
	return readNoSQL("badger", tmp, nil, buckets)
}

type nosqlReader struct {
	driver, dsn, dbName string
}

func (n *nosqlReader) ReadBuckets(buckets ...[]byte) (map[string][]Entry, error) {
	return readNoSQL(n.driver, n.dsn, []nosql.Option{nosql.WithDatabase(n.dbName)}, buckets)
}

func readNoSQL(driver, src string, opts []nosql.Option, buckets [][]byte) (map[string][]Entry, error) {
	db, err := nosql.New(driver, src, opts...)
	if err != nil {
		return nil, fmt.Errorf("open step-ca database: %w", err)
	}
	defer db.Close()
	out := map[string][]Entry{}
	for _, b := range buckets {
		list, err := db.List(b)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("list %s: %w", b, err)
		}
		for _, e := range list {
			out[string(b)] = append(out[string(b)], Entry{Key: e.Key, Value: e.Value})
		}
	}
	return out, nil
}

// readBadgerV2 opens a snapshot copy with Truncate enabled, so that a value
// log copied in the middle of a write is repaired (in the copy only).
func readBadgerV2(dir string, buckets [][]byte) (map[string][]Entry, error) {
	opts := badgerv2.DefaultOptions(dir).WithLogger(nil).WithTruncate(true)
	db, err := badgerv2.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("open step-ca database snapshot: %w", err)
	}
	defer db.Close()
	out := map[string][]Entry{}
	err = db.View(func(txn *badgerv2.Txn) error {
		for _, b := range buckets {
			prefix := badgerEncode(b)
			it := txn.NewIterator(badgerv2.DefaultIteratorOptions)
			for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
				item := it.Item()
				bucket, key, ok := decodeBadgerKey(item.KeyCopy(nil))
				if !ok || !bytes.Equal(bucket, b) {
					continue // table marker or foreign key
				}
				v, err := item.ValueCopy(nil)
				if err != nil {
					it.Close()
					return err
				}
				out[string(b)] = append(out[string(b)], Entry{Key: key, Value: v})
			}
			it.Close()
		}
		return nil
	})
	return out, err
}

// Key layout used by github.com/smallstep/nosql for badger:
// [uint16 LE len(bucket)][bucket][uint16 LE len(key)][key]
func badgerEncode(v []byte) []byte {
	b := make([]byte, 2, 2+len(v))
	binary.LittleEndian.PutUint16(b, uint16(len(v)))
	return append(b, v...)
}

func decodeBadgerKey(k []byte) (bucket, key []byte, ok bool) {
	bucket, rest, ok := splitSection(k)
	if !ok || len(rest) == 0 {
		return nil, nil, false
	}
	key, rest, ok = splitSection(rest)
	if !ok || len(rest) != 0 || len(key) == 0 {
		return nil, nil, false
	}
	return bucket, key, true
}

func splitSection(b []byte) (val, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := int(binary.LittleEndian.Uint16(b))
	if len(b) < 2+n || n == 0 {
		return nil, nil, false
	}
	return b[2 : 2+n], b[2+n:], true
}

func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == "LOCK" || !e.Type().IsRegular() {
			continue
		}
		if err := copyFile(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
