// The same shop as shop.go: verify_token costs three times as much as price_items.
#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace shop {
volatile uint32_t sink;

__attribute__((noinline)) void verify_token(uint32_t rounds) {
	uint32_t h = 17;
	for (uint32_t i = 0; i < rounds; i++)
		h = (h * 31 + (h >> 7)) ^ i;
	sink = sink ^ h;
}

struct Cart {
	std::vector<std::string> items;

	__attribute__((noinline)) void price_items() {
		items.clear();
		for (uint32_t i = 0; i < 500; i++)
			items.push_back("a rather long item name " + std::to_string(i * 7919 % 10007));
		std::sort(items.begin(), items.end()); // the library's work is this function's cost
		sink = sink ^ items[0].size();
	}
};

__attribute__((noinline)) void send_invoices(int to) {
	std::vector<char> page(32 << 10);
	for (int i = 0; i < 32; i++)
		for (size_t sent = 0; sent < page.size();) {
			ssize_t n = send(to, page.data() + sent, page.size() - sent, 0);
			if (n <= 0)
				exit(1);
			sent += n;
		}
}

template <typename Work> void spend(int millis, Work work) {
	auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(millis);
	while (std::chrono::steady_clock::now() < end)
		work();
}
} // namespace shop

int main(int argc, char **argv) {
	int to = -1;
	if (argc > 1) {
		std::string peer = argv[1];
		size_t colon = peer.find(':');
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_port = htons(std::stoi(peer.substr(colon + 1)));
		inet_pton(AF_INET, peer.substr(0, colon).c_str(), &a.sin_addr);
		to = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(to, reinterpret_cast<sockaddr *>(&a), sizeof a))
			return 1;
	}
	shop::Cart cart;
	for (;;) {
		shop::spend(60, [] { shop::verify_token(20000); });
		shop::spend(20, [&] { cart.price_items(); });
		if (to >= 0)
			shop::send_invoices(to);
		std::this_thread::sleep_for(std::chrono::milliseconds(20));
	}
}
