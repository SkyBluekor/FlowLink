//go:build !windows

package main

func isReparse(path string) bool { return false }
