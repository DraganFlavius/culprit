"""The same shop as shop.go: verify_token costs three times as much as price_items."""
import socket
import sys
import time

sink = 0


def verify_token(rounds):
    global sink
    h = 17
    for i in range(rounds):
        h = ((h * 31) & 0xFFFFFFFF) + (h >> 7) ^ i
    sink ^= h


class Cart:
    def __init__(self):
        self.items = [0] * 500

    def price_items(self):
        items = self.items
        for i in range(len(items)):
            items[i] = (i * 7919) % 10007
        gap = len(items) // 2
        while gap:
            for i in range(gap, len(items)):
                item, j = items[i], i
                while j >= gap and items[j - gap] > item:
                    items[j] = items[j - gap]
                    j -= gap
                items[j] = item
            gap //= 2


def send_invoices(to):
    page = bytes(32 << 10)
    for _ in range(32):
        to.sendall(page)


def spend(millis, work):
    end = time.monotonic() + millis / 1000
    while time.monotonic() < end:
        work()


def main():
    to = None
    if len(sys.argv) > 1:
        host, port = sys.argv[1].split(":")
        to = socket.create_connection((host, int(port)))
    cart = Cart()
    while True:
        spend(60, lambda: verify_token(5000))
        spend(20, cart.price_items)
        if to:
            send_invoices(to)
        time.sleep(0.02)


main()
