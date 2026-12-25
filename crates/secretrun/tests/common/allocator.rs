//! Every test program that calls the library installs the allocator itself, like any other program.

#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();
