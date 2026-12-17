// Only the download image overrides OUTPUT_MAX. Its body cannot fit the small
// ext2 overlay. Create a guest-only stream before launching the fixed client.
// The client inherits no mount or directory FD, just the unlinked stream.
// RLIMIT_FSIZE and collect_app independently bound its length.
#if OUTPUT_MAX > 8192U
static int output_stream(void) {
    require(mount("ramfs", "/tmp", "ramfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0);
    int fd = stream_file("/tmp/output");
    require(umount2("/tmp", MNT_DETACH) == 0);
    return fd;
}
#else
#define output_stream() stream_file("/output")
#endif
