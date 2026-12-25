
## Panel UX convention
- Every panel click that changes state must update the UI immediately (optimistic local update + background API + refresh), never wait for the server round-trip. Polling must not overwrite pending optimistic state. Apply to all future buttons/features.
