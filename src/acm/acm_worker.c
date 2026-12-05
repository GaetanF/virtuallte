#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "acm_worker.h"
#include "acm_at.h"
#include "../core.h"
#include "../common/log.h"
#include "../common/usb_worker.h"
#include "../usb/usb_dev.h"
#include "../usb/usb_profile.h"

static void log_at_data(const char *label, const char *data, int len)
{
    char safe[512];
    int i, pos = 0;
    /* Bound on pos: an escaped \r/\n writes 2 chars, so bounding on i would
     * overflow safe[] for input full of CR/LF. Keep 3 bytes of headroom. */
    for (i = 0; i < len && data[i] && pos < (int)(sizeof(safe) - 3); i++) {
        if (data[i] == '\r') {
            safe[pos++] = '\\'; safe[pos++] = 'r';
        } else if (data[i] == '\n') {
            safe[pos++] = '\\'; safe[pos++] = 'n';
        } else {
            safe[pos++] = data[i];
        }
    }
    safe[pos] = '\0';
    LOG_DBG(ACM, "%s %d bytes: [%s]", label, len, safe);
}

void *acm_worker(struct usb_worker *worker)
{
    struct usb_dev *dev = worker->arg;

    while (usb_worker_running(worker))
    {
        int ep_out = usb_dev_ep(dev, USB_EP_ACM_OUT);
        int ep_in = usb_dev_ep(dev, USB_EP_ACM_IN);
        char rx[4096];

        if (ep_out < 0 || ep_in < 0)
        {
            usleep(100000);
            continue;
        }

        int rv = usb_dev_ep_read(dev, ep_out, rx, sizeof(rx) - 1);
        if (rv < 0)
        {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            /* ESHUTDOWN: endpoint gone with the host (disconnect, reset,
             * deconfiguration); it comes back on the next SET_CONFIGURATION. */
            if (errno == ESHUTDOWN)
                LOG_DBG(ACM, "ACM read: endpoint shut down");
            else
                LOG_ERR(ACM, "ACM read errno=%d", errno);
            usleep(100000);
            continue;
        }

        if (rv == 0)
            continue;

        rx[rv] = 0;

        log_at_data("ACM RX", rx, rv);

        const char *resp = at_response(rx);
        uint32_t len = (uint32_t)strlen(resp);

        LOG_TRC(ACM, "ACM TX ep=%d len=%u", ep_in, (unsigned)len);

        int wr = usb_dev_ep_write(dev, ep_in, resp, len, 0);
        if (wr < 0)
        {
            if (errno == ESHUTDOWN)
                LOG_DBG(ACM, "ACM write: endpoint shut down");
            else
                LOG_ERR(ACM, "ACM write errno=%d", errno);
            usleep(100000);
            continue;
        }

        LOG_DBG(ACM, "ACM TX OK %d bytes", wr);
    }

    return NULL;
}
