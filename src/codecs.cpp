/**
 * The one translation unit that compiles the steganography codecs
 * (stb_image, stb_image_write, dr_flac). Empty in a profile without
 * steganography.
 */
#if defined(CIPHERBIRD_HAS_STEGO)
#include "../include/cipherbird/detail/codecs_impl.ipp"
#endif
