// The same shop as shop.go: verifyToken costs three times as much as priceItems.
'use strict';
const net = require('node:net');

let sink = 0;

function verifyToken(rounds) {
  let h = 17;
  for (let i = 0; i < rounds; i++) {
    h = (Math.imul(h, 31) + (h >>> 7)) ^ i;
  }
  sink ^= h;
}

class Cart {
  constructor() {
    this.items = new Array(2000).fill(0);
  }

  priceItems() {
    const { items } = this;
    for (let i = 0; i < items.length; i++) {
      items[i] = (i * 7919) % 10007;
    }
    for (let gap = items.length >> 1; gap > 0; gap >>= 1) {
      for (let i = gap; i < items.length; i++) {
        const item = items[i];
        let j = i;
        for (; j >= gap && items[j - gap] > item; j -= gap) {
          items[j] = items[j - gap];
        }
        items[j] = item;
      }
    }
    sink ^= items[0];
  }
}

const page = Buffer.alloc(32 << 10);
function sendInvoices(to) {
  for (let i = 0; i < 32; i++) {
    to.write(page);
  }
}

function spend(millis, work) {
  const end = performance.now() + millis;
  while (performance.now() < end) {
    work();
  }
}

const cart = new Cart();
let to = null;
if (process.argv[2]) {
  const [host, port] = process.argv[2].split(':');
  to = net.connect(Number(port), host);
}
function round() {
  spend(60, () => verifyToken(20000));
  spend(20, () => cart.priceItems());
  if (to) {
    sendInvoices(to);
  }
  setTimeout(round, 20);
}
round();
