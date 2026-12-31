//go:build !linux

package httpserver

import (
	"net"
	"time"
)

func setUserTimeout(*net.TCPConn, time.Duration) {}
