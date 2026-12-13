#ifndef FIRETUNNEL_H
#define FIRETUNNEL_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Strings are NUL-terminated UTF-8. Pass "" for the default context.
   All strings are copied or parsed before the call returns.
   At most one connection is permitted per process. No caller buffer is retained. */
int32_t ft_start(const char *exit_address, const char *shared_key,
                 const char *context, uint16_t proxy_port);
/* TrustTunnel over HTTP/2. All strings are UTF-8; hostname is checked by TLS.
   Use empty sni to send the same hostname and empty public_ca_pem for system roots. */
int32_t ft_start_trusttunnel(const char *exit_address, const char *hostname, const char *sni,
                            const char *username, const char *password, const char *public_ca_pem,
                            uint16_t proxy_port);
/* Non-blocking, idempotent. Poll ft_status() until the state becomes idle. */
void ft_stop(void);
/* 0 idle; 1 connecting; 2 proxy available; 3 stopping.
   -1 invalid arguments; -2 local port unavailable; -3 timed out;
   -4 connection failed; -5 start rejected because a session already exists.
   -6 authentication refused; -7 TLS or server certificate failed.
   -5 is returned by ft_start only. */
int32_t ft_status(void);

/* FireTunnel dashboard account, stored in the user's native credentials vault.
   All strings are NUL-terminated UTF-8. Network and storage work runs off the UI thread. */
int32_t ft_enroll_init(const char *absolute_app_data, const char *device_name);
int32_t ft_enroll_add(const char *dashboard_link);
int32_t ft_enroll_profile(const char *profile_id, int32_t operation, uint16_t proxy_port);
/* Operations: 0 refresh, 1 remove from this device, 2 sync and connect.
   Returns a size including NUL. No partial data is copied into short buffers.
   Pass NULL, 0 to query size. Contains display metadata; never credentials. */
size_t ft_enroll_snapshot(uint8_t *output, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
