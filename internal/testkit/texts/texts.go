package texts

import (
	"embed"
	"strings"
)

//go:embed *.txt
var files embed.FS

func License(id string) string {
	data, err := files.ReadFile(id + ".txt")
	if err != nil {
		panic(err)
	}
	return string(data)
}

func MIT(holder string) string {
	return strings.Replace(License("MIT"), "<copyright holders>", holder, 1)
}
