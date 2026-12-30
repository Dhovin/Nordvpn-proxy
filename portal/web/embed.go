package web

import (
	"embed"
	"io/fs"
)

//go:embed index.html styles.css app.js
var assets embed.FS

// StaticFS returns the embedded filesystem containing the Web Portal assets.
func StaticFS() (fs.FS, error) {
	return fs.Sub(assets, ".")
}
