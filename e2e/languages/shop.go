// A small shop with two known costs: verifyToken takes three times the CPU of
// priceItems, and sendInvoices sends all the traffic.
package main

import (
	"net"
	"os"
	"sort"
	"time"
)

type cart struct{ items []int }

var sink byte

//go:noinline
func verifyToken(rounds int) {
	h := uint32(17)
	for i := 0; i < rounds; i++ {
		h = (h*31 + h>>7) ^ uint32(i)
	}
	sink ^= byte(h)
}

//go:noinline
func (c *cart) priceItems() {
	for i := range c.items {
		c.items[i] = (i * 7919) % 10007
	}
	sort.Ints(c.items) // the library's work is this function's cost
	sink ^= byte(c.items[0])
}

//go:noinline
func sendInvoices(to net.Conn) {
	page := make([]byte, 32<<10)
	for i := 0; i < 32; i++ {
		if _, err := to.Write(page); err != nil {
			panic(err)
		}
	}
}

func spend(d time.Duration, work func()) {
	for end := time.Now().Add(d); time.Now().Before(end); {
		work()
	}
}

func main() {
	var to net.Conn
	if len(os.Args) > 1 {
		var err error
		if to, err = net.Dial("tcp", os.Args[1]); err != nil {
			panic(err)
		}
	}
	c := &cart{items: make([]int, 2000)}
	for {
		spend(60*time.Millisecond, func() { verifyToken(20000) })
		spend(20*time.Millisecond, c.priceItems)
		if to != nil {
			sendInvoices(to)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
