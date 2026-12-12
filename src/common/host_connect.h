/*
 * What a host request for the data session (request_connect of the AT, MBIM
 * and ctl frontends) answers. 0: taken. -EBUSY: another DNN holds the one
 * data session. Another negative errno: not taken. HOST_CONNECT_NW_BACKOFF:
 * not taken now, a back-off timer of the network holds the profile's
 * establishment (the wish is recorded; the engine sends nothing until the
 * timer ends); the 5GSM cause that started the timer travels in the value.
 */
#ifndef HOST_CONNECT_H
#define HOST_CONNECT_H

#define HOST_CONNECT_NW_BACKOFF_BASE 1000

/* cause: 1..255 */
#define HOST_CONNECT_NW_BACKOFF(cause) \
    (-(HOST_CONNECT_NW_BACKOFF_BASE + (int)(cause)))

/* The 5GSM cause of a refusal under a network back-off, 0 for any other
 * result. */
static inline int host_connect_nw_backoff_cause(int rc)
{
    return rc <= -(HOST_CONNECT_NW_BACKOFF_BASE + 1)
               ? -rc - HOST_CONNECT_NW_BACKOFF_BASE : 0;
}

#endif
