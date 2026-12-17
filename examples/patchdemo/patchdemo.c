#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PAYLOAD 0x100
#define TABLE_SIZE 64

struct packet {
	unsigned short len;
	unsigned char type;
	unsigned char data[MAX_PAYLOAD];
};

static pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
static int table[TABLE_SIZE];

#if PATCHED
__attribute__((noinline)) void report_error(const char *what, unsigned value)
{
	fprintf(stderr, "error: %s (%u)\n", what, value);
}
#endif

__attribute__((noinline)) int parse_header(const unsigned char *buf, size_t size, struct packet *out)
{
	if (size < 3)
		return -1;
	out->len = buf[0] | (buf[1] << 8);
	out->type = buf[2];
#if PATCHED
	if (out->len > MAX_PAYLOAD || out->len > size - 3) {
		report_error("bad payload length", out->len);
		return -1;
	}
#endif
	memcpy(out->data, buf + 3, out->len);
	return 0;
}

__attribute__((noinline)) void update_entry(int index, int value)
{
#if PATCHED
	if (index < 0 || index >= TABLE_SIZE)
		return;
	pthread_mutex_lock(&table_lock);
	table[index] = value;
	pthread_mutex_unlock(&table_lock);
#else
	table[index] = value;
#endif
}

__attribute__((noinline)) int read_slot(int index)
{
#if PATCHED
	if ((unsigned)index >= TABLE_SIZE)
#else
	if (index >= TABLE_SIZE)
#endif
		return -1;
	return table[index];
}

#if !PATCHED
__attribute__((noinline)) void dump_packet(const struct packet *packet)
{
	fprintf(stderr, "dump: type %u, %u bytes\n", packet->type, packet->len);
}
#endif

__attribute__((noinline)) const char *type_name(int type)
{
#if PATCHED
	static const char *names[] = {"ping", "data", "ack", "close"};
	return (type >= 0 && type < 4) ? names[type] : "unknown";
#else
	switch (type) {
	case 0:
		return "ping";
	case 1:
		return "data";
	case 2:
		return "ack";
	case 3:
		return "close";
	default:
		return "unknown";
	}
#endif
}

__attribute__((noinline)) unsigned checksum(const unsigned char *p, size_t n)
{
	unsigned sum = 0;
	for (size_t i = 0; i < n; i++)
		sum = (sum << 1) ^ p[i];
	return sum;
}

int main(void)
{
	unsigned char buf[512];
	size_t size = fread(buf, 1, sizeof(buf), stdin);
	struct packet packet;
	if (parse_header(buf, size, &packet) != 0)
		return 1;
#if !PATCHED
	dump_packet(&packet);
#endif
	update_entry(packet.type, (int)checksum(packet.data, packet.len));
	printf("%s %u %d\n", type_name(packet.type), checksum(packet.data, packet.len), read_slot(packet.type));
	return 0;
}
