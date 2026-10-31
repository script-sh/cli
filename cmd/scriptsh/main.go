package main

import (
	"os"

	"github.com/script-sh/cli/internal/cli"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:]))
}
