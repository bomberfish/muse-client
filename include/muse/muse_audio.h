/*
 * muse_audio.h - small PCM helpers for voice: WAV parsing, conversion to
 * mono 16-bit, and sample-rate conversion. C89, integer arithmetic only,
 * no I/O. Independent of the rest of libmuse.
 */
#ifndef MUSE_AUDIO_H
#define MUSE_AUDIO_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MUSE_WAV_PCM   1 /* integer PCM: 8 (unsigned), 16, 24, 32 bit */
#define MUSE_WAV_FLOAT 3 /* IEEE 754 float, 32 bit */

typedef struct muse_wav_info {
    int format;              /* MUSE_WAV_PCM or MUSE_WAV_FLOAT */
    unsigned channels;       /* 1..16 */
    unsigned bits;           /* bits per sample */
    unsigned long rate;      /* frames per second */
    unsigned block;          /* bytes per frame */
    size_t data_off;         /* offset of the sample data in the buffer */
    size_t frames;           /* whole frames available */
} muse_wav_info;

/* Parse a RIFF/WAVE file held in buf (PCM or float, also inside
 * WAVE_FORMAT_EXTENSIBLE). A data chunk whose declared size runs past the
 * buffer (streamed WAVs) is clipped to what is present.
 * Returns 0, -1 for malformed data, -2 for an unsupported encoding. */
int muse_wav_parse(const unsigned char *buf, size_t n, muse_wav_info *out);

#define MUSE_WAV_HEADER_LEN 44

/* Write the 44-byte header of a 16-bit PCM WAV file holding frames frames
 * of channels interleaved samples at rate Hz. The sample data (little
 * endian) follows it. Returns MUSE_WAV_HEADER_LEN, or 0 if the sizes do
 * not fit a RIFF file. */
size_t muse_wav_header(unsigned char out[MUSE_WAV_HEADER_LEN],
                       unsigned channels, unsigned long rate,
                       unsigned long frames);

/* Convert frames of interleaved samples (format as in w, starting at
 * data) to mono signed 16-bit by averaging the channels. out must hold
 * frames samples. */
void muse_pcm_to_mono16(const unsigned char *data, size_t frames,
                        const muse_wav_info *w, short *out);

/* Streaming sample-rate converter (linear interpolation) for mono 16-bit
 * audio. */
typedef struct muse_resampler {
    unsigned long in_rate, out_rate; /* reduced by their gcd */
    unsigned long frac;              /* position fraction, in 1/out_rate */
    unsigned long pos;               /* integer position (see .c) */
    int have_prev;
    short prev;
} muse_resampler;

/* Rates: in_rate 1..1000000, out_rate 1..65535. Returns 0 or -1. */
int muse_resampler_init(muse_resampler *r, unsigned long in_rate,
                        unsigned long out_rate);
/* Upper bound for the output of one muse_resampler_run() over n inputs. */
size_t muse_resampler_max_out(const muse_resampler *r, size_t n);
/* Convert n input samples; returns the number of samples written to out,
 * which must hold muse_resampler_max_out(r, n). */
size_t muse_resampler_run(muse_resampler *r, const short *in, size_t n,
                          short *out);

#ifdef __cplusplus
}
#endif

#endif
