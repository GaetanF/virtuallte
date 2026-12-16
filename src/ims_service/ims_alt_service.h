#ifndef IMS_ALT_SERVICE_H
#define IMS_ALT_SERVICE_H

/*
 * The 3GPP IM CN subsystem XML body (TS 24.229 §7.6, application/
 * 3gpp-ims+xml) as a 504 (Server Time-out) carries it to ask for S-CSCF
 * restoration (§5.1.2A.1.6). Pure: no PJSIP, no allocation.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Larger bodies are refused unread: the restoration document is a few
 * hundred bytes. */
#define IMS_ALT_SERVICE_BODY_MAX 4096u

/*
 * True when `body` (len bytes, not NUL-terminated) is a well-formed XML
 * document whose root <ims-3gpp>, with a decimal version attribute, has an
 * <alternative-service> child holding a <type> "restoration" and an
 * <action> "initial-registration" (surrounding whitespace aside). Elements
 * and attributes the schema leaves open are allowed.
 *
 * The body is network input. It is read once, in place, within len and
 * IMS_ALT_SERVICE_BODY_MAX, nesting at most 16 deep. Anything outside
 * plain XML elements, attributes, text, comments and processing
 * instructions (a DOCTYPE, an entity declaration, CDATA) makes it false;
 * no reference is expanded: an element's text is compared as written.
 */
bool ims_alt_service_restoration(const uint8_t *body, size_t len);

#endif /* IMS_ALT_SERVICE_H */
