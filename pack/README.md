# bof-poolparty

PoolParty thread-pool BOFs (SafeBreach Labs)

## Modules

- `bof_management_poolparty_v1`
- `bof_management_poolparty_v2`
- `bof_management_poolparty_v3`
- `bof_management_poolparty_v4`
- `bof_management_poolparty_v5`
- `bof_management_poolparty_v6`
- `bof_management_poolparty_v7`
- `bof_management_poolparty_v8`

Each module takes a target PID and an HTTP[S] listener name; the server
compiles a PIC Empire stager for that listener and the BOF injects the
resulting shellcode into the target process without calling
`CreateRemoteThread` or `NtCreateThreadEx`. x64 only. SMB and foreign
listeners are not supported (PIC shellcode is HTTP[S]-only).
