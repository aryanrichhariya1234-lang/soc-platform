package parser

import (
	"bufio"
	"database/sql"
	"log"
	"os"
	"time"

	"soc-platform/internal/db"
)

// TailFile continuously reads new lines appended to a file (like `tail -f`),
// resuming from the last saved byte offset, and sends each new line to handler.
// This is intentionally simple (poll-based) rather than inotify-based, which keeps
// it portable across the Docker volume setups people actually use for this project.
func TailFile(dbConn *sql.DB, path string, handler func(line string), pollInterval time.Duration) {
	for {
		offset, err := db.GetOffset(dbConn, path)
		if err != nil {
			log.Printf("tail %s: get offset error: %v", path, err)
			time.Sleep(pollInterval)
			continue
		}

		f, err := os.Open(path)
		if err != nil {
			log.Printf("tail %s: waiting for file to appear: %v", path, err)
			time.Sleep(pollInterval)
			continue
		}

		stat, err := f.Stat()
		if err != nil {
			f.Close()
			time.Sleep(pollInterval)
			continue
		}

		// File was truncated/rotated: restart from zero.
		if stat.Size() < offset {
			offset = 0
		}

		if _, err := f.Seek(offset, 0); err != nil {
			f.Close()
			time.Sleep(pollInterval)
			continue
		}

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
		var newOffset = offset
		for scanner.Scan() {
			line := scanner.Text()
			newOffset += int64(len(line)) + 1 // +1 for newline
			if line != "" {
				handler(line)
			}
		}
		f.Close()

		if newOffset != offset {
			if err := db.SetOffset(dbConn, path, newOffset); err != nil {
				log.Printf("tail %s: set offset error: %v", path, err)
			}
		}

		time.Sleep(pollInterval)
	}
}
