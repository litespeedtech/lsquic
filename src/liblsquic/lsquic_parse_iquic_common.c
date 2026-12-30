/* Copyright (c) 2017 - 2026 LiteSpeed Technologies Inc.  See LICENSE. */
/*
 * Parsing routines shared by all IETF QUIC versions.
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/types.h>

#include <openssl/rand.h>
#include <openssl/aead.h>

#include "lsquic_types.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_in.h"
#include "lsquic_parse_common.h"
#include "lsquic_parse.h"
#include "lsquic_version.h"
#include "lsquic.h"
#include "lsquic_logger.h"
#include "lsquic_byteswap.h"
#include "lsquic_varint.h"
#include "lsquic_enc_sess.h"
#include "lsquic_tokgen.h"
#include "lsquic_mm.h"
#include "lsquic_engine_public.h"
#include "lsquic_ietf.h"


const enum quic_frame_type lsquic_iquic_byte2type[0x40] =
{
    [0x00] = QUIC_FRAME_PADDING,
    [0x01] = QUIC_FRAME_PING,
    [0x02] = QUIC_FRAME_ACK,
    [0x03] = QUIC_FRAME_ACK,
    [0x04] = QUIC_FRAME_RST_STREAM,
    [0x05] = QUIC_FRAME_STOP_SENDING,
    [0x06] = QUIC_FRAME_CRYPTO,
    [0x07] = QUIC_FRAME_NEW_TOKEN,
    [0x08] = QUIC_FRAME_STREAM,
    [0x09] = QUIC_FRAME_STREAM,
    [0x0A] = QUIC_FRAME_STREAM,
    [0x0B] = QUIC_FRAME_STREAM,
    [0x0C] = QUIC_FRAME_STREAM,
    [0x0D] = QUIC_FRAME_STREAM,
    [0x0E] = QUIC_FRAME_STREAM,
    [0x0F] = QUIC_FRAME_STREAM,
    [0x10] = QUIC_FRAME_MAX_DATA,
    [0x11] = QUIC_FRAME_MAX_STREAM_DATA,
    [0x12] = QUIC_FRAME_MAX_STREAMS,
    [0x13] = QUIC_FRAME_MAX_STREAMS,
    [0x14] = QUIC_FRAME_BLOCKED,
    [0x15] = QUIC_FRAME_STREAM_BLOCKED,
    [0x16] = QUIC_FRAME_STREAMS_BLOCKED,
    [0x17] = QUIC_FRAME_STREAMS_BLOCKED,
    [0x18] = QUIC_FRAME_NEW_CONNECTION_ID,
    [0x19] = QUIC_FRAME_RETIRE_CONNECTION_ID,
    [0x1A] = QUIC_FRAME_PATH_CHALLENGE,
    [0x1B] = QUIC_FRAME_PATH_RESPONSE,
    [0x1C] = QUIC_FRAME_CONNECTION_CLOSE,
    [0x1D] = QUIC_FRAME_CONNECTION_CLOSE,
    [0x1E] = QUIC_FRAME_HANDSHAKE_DONE,
    [0x1F] = QUIC_FRAME_INVALID,
    [0x20] = QUIC_FRAME_INVALID,
    [0x21] = QUIC_FRAME_INVALID,
    [0x22] = QUIC_FRAME_INVALID,
    [0x23] = QUIC_FRAME_INVALID,
    [0x24] = QUIC_FRAME_INVALID,
    [0x25] = QUIC_FRAME_INVALID,
    [0x26] = QUIC_FRAME_INVALID,
    [0x27] = QUIC_FRAME_INVALID,
    [0x28] = QUIC_FRAME_INVALID,
    [0x29] = QUIC_FRAME_INVALID,
    [0x2A] = QUIC_FRAME_INVALID,
    [0x2B] = QUIC_FRAME_INVALID,
    [0x2C] = QUIC_FRAME_INVALID,
    [0x2D] = QUIC_FRAME_INVALID,
    [0x2E] = QUIC_FRAME_INVALID,
    [0x2F] = QUIC_FRAME_INVALID,
    [0x30] = QUIC_FRAME_DATAGRAM,
    [0x31] = QUIC_FRAME_DATAGRAM,
    [0x32] = QUIC_FRAME_INVALID,
    [0x33] = QUIC_FRAME_INVALID,
    [0x34] = QUIC_FRAME_INVALID,
    [0x35] = QUIC_FRAME_INVALID,
    [0x36] = QUIC_FRAME_INVALID,
    [0x37] = QUIC_FRAME_INVALID,
    [0x38] = QUIC_FRAME_INVALID,
    [0x39] = QUIC_FRAME_INVALID,
    [0x3A] = QUIC_FRAME_INVALID,
    [0x3B] = QUIC_FRAME_INVALID,
    [0x3C] = QUIC_FRAME_INVALID,
    [0x3D] = QUIC_FRAME_INVALID,
    [0x3E] = QUIC_FRAME_INVALID,
    [0x3F] = QUIC_FRAME_INVALID,
};


int
lsquic_iquic_gen_retry_pkt (unsigned char *buf, size_t bufsz,
        const struct lsquic_engine_public *enpub,
        const lsquic_cid_t *scid, const lsquic_cid_t *dcid,
        enum lsquic_version version, const struct sockaddr *sockaddr,
        uint8_t random_nybble)
{
    struct token_generator *const tokgen = enpub->enp_tokgen;
    const unsigned our_scid_len = enpub->enp_settings.es_scid_len;
    unsigned char *const end = buf + bufsz;
    unsigned char *p = buf;
    lsquic_ver_tag_t ver_tag;
    size_t ad_len, out_len;
    unsigned ret_ver;
    ssize_t sz;
#define INTEGRITY_TAG_LEN 16

    /* [RFC 9001] Section 5.8 (Retry Packet Integrity) specifies the layout
     * of the Retry Pseudo-Packet:
     */
    unsigned char ad_buf[
        1 + MAX_CID_LEN     /* ODCID */
      + 1 + 4               /* Type and version */
      + 1 + MAX_CID_LEN     /* DCID */
      + 1 + MAX_CID_LEN     /* SCID */
      + MAX_RETRY_TOKEN_LEN /* Retry token */
    ];

    unsigned char tag[INTEGRITY_TAG_LEN];

    /* See [draft-ietf-quic-transport-25], Section 17.2.5 */

    if (bufsz < 1 + sizeof(ver_tag) + 1 + our_scid_len + 1 + dcid->len
                        + MAX_RETRY_TOKEN_LEN + INTEGRITY_TAG_LEN)
        return -1;

    p = ad_buf;
    *p++ = dcid->len;
    memcpy(p, dcid->idbuf, dcid->len);
    p += dcid->len;
    /* [RFC 9369], Section 3.2 changes the Retry packet type to zero. */
    *p++ = (version == LSQVER_I002 ? 0xC0 : 0xF0) | random_nybble;
    ver_tag = lsquic_ver2tag(version);
    memcpy(p, &ver_tag, sizeof(ver_tag));
    p += sizeof(ver_tag);

    *p++ = scid->len;
    memcpy(p, scid->idbuf, scid->len);
    p += scid->len;
    *p++ = our_scid_len;
    enpub->enp_generate_scid(enpub->enp_gen_scid_ctx, NULL, p, our_scid_len);
    p += our_scid_len;
    sz = lsquic_tg_generate_retry(tokgen, p, end - p,
                        p - our_scid_len, our_scid_len, sockaddr, dcid);
    if (sz < 0)
        return -1;
    p += sz;
    ad_len = p - ad_buf;

    ret_ver = lsquic_version_2_retryver(version);
    out_len = sizeof(tag);
    if (!(1 == EVP_AEAD_CTX_seal(&enpub->enp_retry_aead_ctx[ret_ver], tag,
                &out_len, out_len, lsquic_retry_nonce_buf[ret_ver],
                IETF_RETRY_NONCE_SZ,
                NULL, 0, ad_buf, ad_len) && out_len == sizeof(tag)))
        return -1;

    memcpy(buf, ad_buf + 1 + dcid->len, ad_len - 1 - dcid->len);
    memcpy(buf + ad_len - 1 - dcid->len, tag, sizeof(tag));
    return ad_len - 1 - dcid->len + sizeof(tag);
}
