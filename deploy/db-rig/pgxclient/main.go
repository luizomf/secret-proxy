// pgxclient: the db-rig's Go client (pgx v5) through a Postgres relay
// socket: a query, a COPY of 50000 rows, and a cancel (pgx sends a
// CancelRequest when the context ends mid-query). Prints "ok ..." or
// "FAIL ..." lines; the connection string comes from PGX_DSN.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func main() {
	ctx := context.Background()
	c, err := pgx.Connect(ctx, os.Getenv("PGX_DSN"))
	if err != nil {
		fmt.Println("FAIL pgx connect:", err)
		return
	}
	defer c.Close(ctx)
	var who string
	if err := c.QueryRow(ctx, "select current_user").Scan(&who); err != nil {
		fmt.Println("FAIL pgx query:", err)
		return
	}
	fmt.Println("ok   pgx: current_user", who)
	c.Exec(ctx, "drop table if exists pgx_copy")
	if _, err := c.Exec(ctx, "create table pgx_copy (n int, s text)"); err != nil {
		fmt.Println("FAIL pgx create:", err)
		return
	}
	rows := make([][]any, 50000)
	for i := range rows {
		rows[i] = []any{i, strings.Repeat("x", 40)}
	}
	n, err := c.CopyFrom(ctx, pgx.Identifier{"pgx_copy"}, []string{"n", "s"}, pgx.CopyFromRows(rows))
	if err != nil || n != 50000 {
		fmt.Println("FAIL pgx copy:", n, err)
	} else {
		fmt.Println("ok   pgx: COPY 50000 rows")
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	t0 := time.Now()
	_, err = c.Exec(qctx, "select pg_sleep(30)")
	if err != nil && time.Since(t0) < 10*time.Second {
		fmt.Println("ok   pgx: cancel ended pg_sleep(30) after", time.Since(t0).Round(time.Second))
	} else {
		fmt.Println("FAIL pgx cancel:", time.Since(t0), err)
	}
}
