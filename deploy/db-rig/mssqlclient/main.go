// mssqlclient: the db-rig's Go client (go-mssqldb) through an MSSQL
// relay socket, dialed directly with a custom dialer (no bridge): the
// login, a bulk copy of 20000 rows, and an attention (go-mssqldb sends
// one when the context ends mid-query), then the same connection again.
// Prints "ok ..." or "FAIL ..." lines; the socket comes from MSSQL_SOCK,
// the connection string from MSSQL_DSN.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
)

type sockDialer string

func (s sockDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", string(s))
}

func main() {
	ctx := context.Background()
	conn, err := mssql.NewConnector(os.Getenv("MSSQL_DSN"))
	if err != nil {
		fmt.Println("FAIL go-mssqldb connector:", err)
		return
	}
	conn.Dialer = sockDialer(os.Getenv("MSSQL_SOCK"))
	db := sql.OpenDB(conn)
	defer db.Close()
	db.SetMaxOpenConns(1)
	var who, enc string
	if err := db.QueryRowContext(ctx, "select suser_sname(), encrypt_option from sys.dm_exec_connections where session_id = @@spid").Scan(&who, &enc); err != nil {
		fmt.Println("FAIL go-mssqldb query:", err)
		return
	}
	fmt.Printf("ok   go-mssqldb over the socket: login %s, encrypted upstream %s\n", who, enc)
	if _, err := db.ExecContext(ctx, "drop table if exists copied; create table copied (n int, s nvarchar(100))"); err != nil {
		fmt.Println("FAIL go-mssqldb create:", err)
		return
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		fmt.Println("FAIL go-mssqldb begin:", err)
		return
	}
	stmt, err := tx.PrepareContext(ctx, mssql.CopyIn("copied", mssql.BulkOptions{}, "n", "s"))
	if err != nil {
		fmt.Println("FAIL go-mssqldb copyin:", err)
		return
	}
	for i := range 20000 {
		if _, err := stmt.ExecContext(ctx, i, strings.Repeat("x", 80)); err != nil {
			fmt.Println("FAIL go-mssqldb bulk row:", err)
			return
		}
	}
	if _, err := stmt.ExecContext(ctx); err != nil {
		fmt.Println("FAIL go-mssqldb bulk:", err)
		return
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		fmt.Println("FAIL go-mssqldb commit:", err)
		return
	}
	var n int
	if err := db.QueryRowContext(ctx, "select count(*) from copied").Scan(&n); err != nil || n != 20000 {
		fmt.Println("FAIL go-mssqldb count:", n, err)
	} else {
		fmt.Println("ok   go-mssqldb: bulk copy of 20000 rows")
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	t0 := time.Now()
	_, err = db.ExecContext(qctx, "waitfor delay '00:00:30'")
	if err != nil && time.Since(t0) < 10*time.Second {
		fmt.Println("ok   go-mssqldb: an attention ended waitfor 30s after", time.Since(t0).Round(time.Second))
	} else {
		fmt.Println("FAIL go-mssqldb attention:", time.Since(t0), err)
	}
	if err := db.QueryRowContext(ctx, "select suser_sname()").Scan(&who); err != nil {
		fmt.Println("FAIL go-mssqldb after the attention:", err)
	} else {
		fmt.Println("ok   go-mssqldb: the session goes on after the attention:", who)
	}
}
