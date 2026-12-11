// C ABI of crates/iroh-tunnel-ffi. Every function returns a JSON string that
// must be released with moltis_tunnel_free. Calls block: never use them on the
// main thread.

#ifndef MOLTIS_BRIDGING_HEADER_H
#define MOLTIS_BRIDGING_HEADER_H

#include <stdint.h>

char *moltis_tunnel_start(const char *data_dir);
char *moltis_tunnel_pair(const char *code, const char *device_name);
char *moltis_tunnel_servers(void);
char *moltis_tunnel_forward(const char *server_id, uint16_t preferred_port);
char *moltis_tunnel_forget(const char *server_id);
void moltis_tunnel_free(char *ptr);

#endif
