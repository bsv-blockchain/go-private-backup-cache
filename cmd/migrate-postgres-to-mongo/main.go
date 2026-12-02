// Command migrate-postgres-to-mongo moves a deployment's stored blobs from the Postgres
// store to the MongoDB store. Every committed blob is copied with its log entry kept
// exactly: sequence, sha256, prev_sha256, size and created_at. Authentication nonces are
// not copied; they live minutes, and a client whose nonce is gone simply authenticates
// again.
//
// Stop the server first, so the source does not change under the run.
//
// It never overwrites. A blob whose key is already stored in MongoDB is "same" when its
// sha256 and size match and a conflict when they do not, and the stored one is kept. A
// rerun copies nothing it already copied.
//
// Without -apply it is a dry run: it writes nothing, but still reads every source chunk
// and checks each blob's bytes against its log entry. With -apply, every blob it copies
// is then read back from MongoDB and its sha256 checked (-verify=false skips that).
//
//	migrate-postgres-to-mongo -source-dsn "$SOURCE_DSN" -target-url "$TARGET_URL" [-apply]
//
// TARGET_URL is a mongodb:// or mongodb+srv:// URL, the database in its path as for
// DATABASE_URL. Exit status: 0 when every blob is in place and verified, 2 on a conflict
// or a failed verification, 1 on error.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	_ "github.com/lib/pq" // registers the "postgres" database/sql driver

	"github.com/bsv-blockchain/go-private-backup-cache/internal/blobstore"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	fs := flag.NewFlagSet("migrate-postgres-to-mongo", flag.ContinueOnError)
	sourceDSN := fs.String("source-dsn", os.Getenv("SOURCE_DSN"), "Postgres DSN of the source (default $SOURCE_DSN)")
	targetURL := fs.String("target-url", os.Getenv("TARGET_URL"), "MongoDB URL of the target, database in the path (default $TARGET_URL)")
	apply := fs.Bool("apply", false, "write to MongoDB; without it, only check and report")
	verify := fs.Bool("verify", true, "with -apply, read every copied blob back and check its sha256")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *sourceDSN == "" || *targetURL == "" {
		log.Error("-source-dsn and -target-url are required (or SOURCE_DSN, TARGET_URL)")
		return 1
	}
	if blobstore.IsMongoURL(*sourceDSN) || !blobstore.IsMongoURL(*targetURL) {
		log.Error("the source must be a Postgres DSN and the target a mongodb:// or mongodb+srv:// URL")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	src, err := sql.Open("postgres", *sourceDSN)
	if err != nil {
		log.Error("open source", "error", err)
		return 1
	}
	defer func() { _ = src.Close() }()
	if perr := src.PingContext(ctx); perr != nil {
		log.Error("ping source", "error", perr)
		return 1
	}

	// NewMongoStore creates the target's indexes, which the import relies on to catch a
	// key that is stored twice. That is the only write a dry run makes.
	dst, err := blobstore.NewMongoStore(ctx, *targetURL)
	if err != nil {
		log.Error("open target", "error", err)
		return 1
	}
	defer func() { _ = dst.Close() }()

	mode := "dry run: nothing written"
	if *apply {
		mode = "applying"
	}
	log.Info("migrate-postgres-to-mongo", "mode", mode, "target_database", dst.Database().Name())

	r, err := migrate(ctx, src, dst, *apply, *verify, log)
	if err != nil {
		log.Error("migration stopped", "error", err)
		return 1
	}
	verb := "would insert"
	if *apply {
		verb = "inserted"
	}
	_, _ = fmt.Fprintf(os.Stdout, "%s %d (%d bytes), same %d, conflict %d\n", verb, r.Inserted, r.Bytes, r.Same, r.Conflict)
	if *apply && *verify {
		_, _ = fmt.Fprintf(os.Stdout, "verified %d, verification failed %d\n", r.Verified, r.VerifyFailed)
	}
	for _, k := range r.Conflicts {
		_, _ = fmt.Fprintf(os.Stdout, "conflict: %s (target kept)\n", k)
	}
	for _, f := range r.Failures {
		_, _ = fmt.Fprintf(os.Stdout, "verify failed: %s\n", f)
	}
	if r.Conflict > 0 || r.VerifyFailed > 0 {
		return 2
	}
	return 0
}
