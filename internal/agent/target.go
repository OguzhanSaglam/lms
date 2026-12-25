package agent

import "runtime"

func goTarget() string { return runtime.GOOS + "/" + runtime.GOARCH }
