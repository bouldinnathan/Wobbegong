# Wobbegong v0.1.5 delivery checklist

Use `./watch-coverage --list V016` for the v0.1.6 Update button,
`./watch-coverage --list V015` for the v0.1.5 release and
`./watch-coverage --list ROADMAP` for the December 28 backlog and later
additions. The roadmap reuses the original task IDs, including the
physical-device checks. Publishing Linux does not complete those checks.

### Active blockers

| Task or release | Who | Blocker | What would unblock it |
| --- | --- | --- | --- |
| MOB-07 | Engineering | Second Android approval on one emulator host | Use the two-stock-emulator run to distinguish router delivery, rejected approval and missing fallback code. The two-host trial passed. Keep this open until the single-host result is understood. |

## SHIP | Linux v0.1.5

- [x] SHIP-01 [released] Reconcile the linked-device changes with the public preview. Keep the 0.1.5 manifest and separate private Android configuration.
- [x] SHIP-02 [released] Build the Linux desktop, router and headless tools. Verify two separately approved inboxes on the release binaries with the original device offline.
- [x] SHIP-03 [released] Sign the release record, APT and pacman packages and stable update notices. Preserve previous withdrawal history.
- [x] SHIP-04 [released] Publish the tagged release and check that the live APT, pacman and portable channels offer the same revision.
- [x] SHIP-05 [released] Publish the checked one-paste commands, upgrade instructions and known limits on main and dev.

| View | Dashboard label | Steps in order |
| --- | --- | --- |
| V016 | Linux v0.1.6 | REL-21 |
| V015 | Linux v0.1.5 | SHIP |
| PRIORITY | Update button | REL-21 |
| ROADMAP | Project roadmap | REL-21 SHIP MOB-07 MOB-02 MOB-01 MOB-03 MOB-04 MOB-05 MOB-06 MOB-08 DAY-01 DAY-06 DAY-10 DAY-11 DAY-12 DAY-13 NET-07 NODE-08 NODE-10 NODE-11 STORE-09 STORE-11 STORE-12 STORE-13 STORE-14 STORE-15 STORE-16 REL-04 MEDIA-03 MEDIA-05 MEDIA-06 MEDIA-08 MEDIA-13 MEDIA-14 MEDIA-16 MEDIA-17 MEDIA-18 MEDIA-19 COM-02 COM-03 COM-04 COM-05 COM-07 COM-08 COM-09 COM-10 EXT-03 EXT-06 EXT-07 EXT-08 EXT-09 EXT-10 EXT-11 EXT-12 BETA-02 BETA-03 BETA-04 PROD-01 PROD-02 PROD-03 PROD-04 PROD-05 PROD-08 PROD-09 |
