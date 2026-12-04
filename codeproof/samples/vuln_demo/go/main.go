package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
)

// Search 示例：SQL 通过 Sprintf 拼接。
func Search(db *sql.DB, name string) (*sql.Rows, error) {
	query := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
	return db.Query(query)
}

// SearchSafe 对照：占位符绑定。
func SearchSafe(db *sql.DB, name string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE name = ?", name)
}

// Client 示例：跳过证书校验。
func Client() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}
