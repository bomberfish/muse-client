/* PCM helpers: WAV parsing, mono 16-bit conversion, resampling. C89,
 * integer arithmetic only (no float, no 64-bit types). */
#include <string.h>
#include "muse/muse_audio.h"

#define LE16(p) ((unsigned)(p)[0] | ((unsigned)(p)[1] << 8))
#define LE32(p) ((unsigned long)(p)[0] | ((unsigned long)(p)[1] << 8) | \
                 ((unsigned long)(p)[2] << 16) | ((unsigned long)(p)[3] << 24))

/* KSDATAFORMAT_SUBTYPE_* GUID tail after the 2-byte format code. */
static const unsigned char GUID_TAIL[14] = {
    0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00,
    0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71
};

int muse_wav_parse(const unsigned char *buf, size_t n, muse_wav_info *out)
{
    size_t off = 12;
    int have_fmt = 0;

    if (!buf || !out || n < 12 || memcmp(buf, "RIFF", 4) != 0 ||
        memcmp(buf + 8, "WAVE", 4) != 0)
        return -1;
    memset(out, 0, sizeof *out);
    while (n - off >= 8) {
        const unsigned char *h = buf + off;
        unsigned long sz = LE32(h + 4);
        size_t avail = n - off - 8;

        if (memcmp(h, "fmt ", 4) == 0) {
            const unsigned char *f = h + 8;
            unsigned tag;
            if (sz < 16 || sz > avail)
                return -1;
            tag = LE16(f);
            out->channels = LE16(f + 2);
            out->rate = LE32(f + 4);
            out->block = LE16(f + 12);
            out->bits = LE16(f + 14);
            if (tag == 0xFFFEU) {
                if (sz < 40 || memcmp(f + 26, GUID_TAIL, 14) != 0)
                    return -2;
                tag = LE16(f + 24);
            }
            if (tag == 1)
                out->format = MUSE_WAV_PCM;
            else if (tag == 3)
                out->format = MUSE_WAV_FLOAT;
            else
                return -2;
            if (out->channels < 1 || out->channels > 16 || out->rate < 1 ||
                out->rate > 1000000UL)
                return -1;
            if (out->format == MUSE_WAV_PCM
                    ? (out->bits != 8 && out->bits != 16 && out->bits != 24 &&
                       out->bits != 32)
                    : out->bits != 32)
                return -2;
            if (out->block != out->channels * (out->bits / 8))
                return -1;
            have_fmt = 1;
        } else if (memcmp(h, "data", 4) == 0) {
            if (!have_fmt)
                return -1;
            out->data_off = off + 8;
            /* streamed files declare 0 or 0xffffffff: take what is here */
            if (sz > avail || sz == 0)
                sz = (unsigned long)avail;
            out->frames = (size_t)sz / out->block;
            return 0;
        }
        if (sz > avail)
            return -1;
        off += 8 + (size_t)sz;
        if ((sz & 1) && off < n)
            off++; /* chunks are padded to even sizes */
    }
    return -1;
}

static void put32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

size_t muse_wav_header(unsigned char out[MUSE_WAV_HEADER_LEN],
                       unsigned channels, unsigned long rate,
                       unsigned long frames)
{
    unsigned long block = 2UL * channels, data;
    if (channels < 1 || channels > 16 || rate < 1 || rate > 1000000UL ||
        frames > (0xffffffffUL - 36UL) / block)
        return 0;
    data = frames * block;
    memcpy(out, "RIFF", 4);
    put32(out + 4, 36UL + data);
    memcpy(out + 8, "WAVEfmt ", 8);
    put32(out + 16, 16);
    out[20] = 1;               /* PCM */
    out[21] = 0;
    out[22] = (unsigned char)channels;
    out[23] = 0;
    put32(out + 24, rate);
    put32(out + 28, rate * block);
    out[32] = (unsigned char)block;
    out[33] = 0;
    out[34] = 16;
    out[35] = 0;
    memcpy(out + 36, "data", 4);
    put32(out + 40, data);
    return MUSE_WAV_HEADER_LEN;
}

/* One sample, as signed 16-bit offset by 32768 (0..65535). */
static unsigned long sample16(const unsigned char *p, const muse_wav_info *w)
{
    if (w->format == MUSE_WAV_FLOAT) {
        unsigned long bits = LE32(p);
        unsigned long mant = (bits & 0x7fffffUL) | 0x800000UL;
        int ex = (int)((bits >> 23) & 0xff), neg = (int)(bits >> 31);
        unsigned long mag;
        if (ex == 0)
            return 32768UL; /* zero and denormals */
        /* |x| * 32768 = mant * 2^(ex - 127 - 23 + 15) */
        if (ex >= 127)
            mag = 32768UL;
        else if (135 - ex >= 32)
            mag = 0;
        else
            mag = mant >> (135 - ex);
        /* reference conversion: x < 0 ? x*32768 : x*32767 */
        if (neg)
            return 32768UL - (mag > 32768UL ? 32768UL : mag);
        return 32768UL + mag * 32767UL / 32768UL;
    }
    switch (w->bits) {
    case 8:
        return (unsigned long)p[0] << 8; /* unsigned 8-bit */
    case 16:
        return (LE16(p) ^ 0x8000U) & 0xffffU;
    case 24:
        return (LE16(p + 1) ^ 0x8000U) & 0xffffU;
    default:
        return (LE16(p + 2) ^ 0x8000U) & 0xffffU;
    }
}

void muse_pcm_to_mono16(const unsigned char *data, size_t frames,
                        const muse_wav_info *w, short *out)
{
    size_t i;
    unsigned c, bps = w->bits / 8;
    for (i = 0; i < frames; i++) {
        const unsigned char *f = data + i * w->block;
        unsigned long sum = 0;
        for (c = 0; c < w->channels; c++)
            sum += sample16(f + c * bps, w);
        out[i] = (short)((long)(sum / w->channels) - 32768L);
    }
}

/* ---- resampler ------------------------------------------------------------
 * Position P = pos + frac/out_rate, in input samples, counted from the
 * last sample of the previous block (prev). Output samples are taken at
 * P, P + in/out, ... while the sample after floor(P) is available. */

static unsigned long gcd(unsigned long a, unsigned long b)
{
    while (b) {
        unsigned long t = a % b;
        a = b;
        b = t;
    }
    return a;
}

int muse_resampler_init(muse_resampler *r, unsigned long in_rate,
                        unsigned long out_rate)
{
    unsigned long g;
    if (!r || in_rate < 1 || in_rate > 1000000UL || out_rate < 1 ||
        out_rate > 65535UL)
        return -1;
    g = gcd(in_rate, out_rate);
    memset(r, 0, sizeof *r);
    r->in_rate = in_rate / g;
    r->out_rate = out_rate / g;
    return 0;
}

size_t muse_resampler_max_out(const muse_resampler *r, size_t n)
{
    return (n / r->in_rate + 1) * r->out_rate + 1;
}

size_t muse_resampler_run(muse_resampler *r, const short *in, size_t n,
                          short *out)
{
    size_t k = 0;
    unsigned long step = r->in_rate / r->out_rate;
    unsigned long rem = r->in_rate % r->out_rate;

    if (!n)
        return 0;
    if (r->in_rate == r->out_rate) {
        memcpy(out, in, n * sizeof *in);
        return n;
    }
    if (!r->have_prev) {
        r->have_prev = 1;
        r->prev = in[0];
        in++;
        n--;
    }
    /* g(i): i == 0 -> prev, else in[i - 1]; valid for i <= n */
    while (r->pos < n) {
        long a = r->pos == 0 ? r->prev : in[r->pos - 1];
        long b = in[r->pos];
        /* frac in 1/32768 units; all terms stay below 2^31 */
        unsigned long f = r->frac * 32768UL / r->out_rate;
        unsigned long v = (unsigned long)(a + 32768L) * (32768UL - f) +
                          (unsigned long)(b + 32768L) * f + 16384UL;
        out[k++] = (short)((long)(v / 32768UL) - 32768L);
        r->pos += step;
        r->frac += rem;
        if (r->frac >= r->out_rate) {
            r->frac -= r->out_rate;
            r->pos++;
        }
    }
    r->pos -= n;
    if (n)
        r->prev = in[n - 1];
    return k;
}
