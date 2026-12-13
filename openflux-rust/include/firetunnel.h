#ifndef FIRETUNNEL_H
#define FIRETUNNEL_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Strings are NUL-terminated UTF-8. Pass "" for the default context.
   All strings are copied or parsed before the call returns.
   At most one connection is permitted per process. No caller buffer is retained. */
int32_t ft_start(const char *exit_address, const char *shared_key,
                 const char *context, uint16_t proxy_port);
/* Non-blocking, idempotent. Poll ft_status() until the state becomes idle. */
void ft_stop(void);
/* 0 idle; 1 connecting; 2 proxy available; 3 stopping.
   -1 invalid arguments; -2 local port unavailable; -3 timed out;
   -4 connection failed; -5 start rejected because a session already exists.
   -5 is returned by ft_start only. */
int32_t ft_status(void);

#ifdef __cplusplus
}
#endif
#endif
