//! Every test program that calls the library installs the allocator itself, like any other program.

#[global_allocator]
static ALLOCATOR: secretrun::secret_heap::SecretAlloc =
    secretrun::secret_heap::SecretAlloc::system();
