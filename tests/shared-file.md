# The file behind a process's shared mapping

Host-only test, no darlingserver build needed. From the repository root:

```sh
tests/run-host.sh shared_file
```

`shared_file` compiles the unchanged `src/shared-file.cpp`; the test stands between it and `open()` (`ld --wrap`), to refuse the way
through `/proc/<pid>/map_files` as Linux does in a user namespace, and to put another file under a descriptor's number between the
look and the open. It checks:

- that the way through the mapping is used where Linux allows it, and nobody's descriptors are looked at then;
- that where it is refused (EPERM, EACCES) the very same memory comes from the keeper's descriptors;
- that without a file of this device and inode, with a pipe, with another file swapped in, or without a keeper the answer is -1 with
  the first way's error, never another file, and no descriptor is left open;
- that any other error is given back as it is;
- that a program is known by the file it runs (`runs`): not a copy of the same name, not a file only mapped to read, not one that is gone.

Not covered here: that Linux refuses the mapping's way in a user namespace, and which of the server's processes are asked about.
