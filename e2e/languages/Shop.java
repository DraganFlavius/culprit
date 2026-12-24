import java.io.OutputStream;
import java.net.Socket;

/** The same shop as shop.go: verifyToken costs three times as much as priceItems. */
public class Shop {
    static byte sink;

    static void verifyToken(int rounds) {
        long h = 1125899906842597L;
        for (int i = 0; i < rounds; i++) {
            h = 31 * h + (h >>> 7) ^ i;
        }
        sink ^= (byte) h;
    }

    static class Cart {
        final int[] items = new int[2000];

        void priceItems() {
            for (int i = 0; i < items.length; i++) {
                items[i] = (int) ((i * 7919L) % 10007);
            }
            for (int gap = items.length / 2; gap > 0; gap /= 2) {
                for (int i = gap; i < items.length; i++) {
                    int item = items[i];
                    int j = i;
                    for (; j >= gap && items[j - gap] > item; j -= gap) {
                        items[j] = items[j - gap];
                    }
                    items[j] = item;
                }
            }
            sink ^= (byte) items[0];
        }
    }

    static void sendInvoices(OutputStream to) throws Exception {
        byte[] page = new byte[32 << 10];
        for (int i = 0; i < 32; i++) {
            to.write(page);
        }
    }

    interface Work {
        void run() throws Exception;
    }

    static void spend(long millis, Work work) throws Exception {
        long end = System.nanoTime() + millis * 1_000_000;
        while (System.nanoTime() < end) {
            work.run();
        }
    }

    public static void main(String[] args) throws Exception {
        OutputStream to = null;
        if (args.length > 0) {
            String[] peer = args[0].split(":");
            to = new Socket(peer[0], Integer.parseInt(peer[1])).getOutputStream();
        }
        Cart cart = new Cart();
        while (true) {
            spend(60, () -> verifyToken(20_000));
            spend(20, cart::priceItems);
            if (to != null) {
                sendInvoices(to);
            }
            Thread.sleep(20);
        }
    }
}
