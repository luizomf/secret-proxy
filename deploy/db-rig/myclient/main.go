// myclient: the db-rig's Go client (go-sql-driver/mysql) through a MySQL
// relay socket: a query, and a 20 MiB value written and read back, so a
// command spans two packets (the relay must pass its continuation).
// Prints "ok ..." or "FAIL ..." lines; the DSN comes from MY_DSN.
package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"

	_ "github.com/go-sql-driver/mysql"
)

func main() {
	db, err := sql.Open("mysql", os.Getenv("MY_DSN"))
	if err != nil {
		fmt.Println("FAIL go-sql-driver open:", err)
		return
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var who string
	if err := db.QueryRow("select current_user()").Scan(&who); err != nil {
		fmt.Println("FAIL go-sql-driver query:", err)
		return
	}
	fmt.Println("ok   go-sql-driver: current_user", who)
	big := bytes.Repeat([]byte("z"), 20<<20)
	db.Exec("drop table if exists big")
	if _, err := db.Exec("create table big (b longblob)"); err != nil {
		fmt.Println("FAIL go-sql-driver create:", err)
		return
	}
	if _, err := db.Exec("insert into big values (?)", big); err != nil {
		fmt.Println("FAIL go-sql-driver insert 20 MiB:", err)
		return
	}
	var back []byte
	if err := db.QueryRow("select b from big").Scan(&back); err != nil || !bytes.Equal(back, big) {
		fmt.Println("FAIL go-sql-driver read back 20 MiB:", len(back), err)
		return
	}
	fmt.Println("ok   go-sql-driver: 20 MiB in and out (multi-packet commands)")
}
