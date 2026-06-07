# Blockchain Attendance System — Formative 2

Extends Formative 1 with **token transactions**, a **pending pool**, and **mining simulation** (Solo, Pool, Cloud).

---

## Compilation

```bash
gcc -o blockchain blockchain_attendance.c -lm -Wall
```

No external libraries needed — SHA-256 is implemented internally.

---

## Running

```bash
./blockchain                          # default: UTXO model, difficulty 2
./blockchain --difficulty 3           # set PoW difficulty (1–4)
./blockchain --model account          # start in Account-based model
./blockchain --difficulty 1 --model account
```

---

## Switching Transaction Models (at runtime)

From the main menu, choose **option 10**.  
This toggles between **UTXO** and **Account-based** models. All balances are reset on switch.

Alternatively, start with `--model utxo` or `--model account`.

---

## Setting Mining Difficulty

- Command-line: `./blockchain --difficulty 3`
- At runtime: choose **option 11** from the menu (valid range: 1–4)
- Default: 2 leading zeros required in block hash

Higher difficulty = exponentially more hash attempts.

---

## Testing Mining Simulations

### Quick automated demo (all edge cases):
Select **option 12** from the menu.

This runs:
1. Attendance marking (PRESENT, LATE, ABSENT)
2. Solo mining with PoW attempt count
3. Pool mining with reward-sharing table
4. Cloud mining (multi-round P&L)
5. Insufficient balance transfer (rejected)
6. Nonce mismatch (Account model)
7. Unprofitable cloud rental warning

### Manual step-by-step:
1. Mark some attendance records (option 1)
2. View pending pool (option 2)
3. Mine with Solo (3), Pool (4), or Cloud (5)
4. View confirmed blockchain (option 6)
5. View balances (option 7)

---

## Manual Token Transfer

- Choose **option 8**
- For UTXO: enter sender ID, recipient ID, amount (fee auto-deducted, change returned)
- For Account: enter sender ID, recipient ID, amount, **and current nonce** (rejected if wrong)

---

## Transaction History (Account model only)

- Choose **option 9**, enter a student ID
- Shows full linked-list history: sender, recipient, amount, fee, nonce, timestamp

---

## Edge Cases Tested

| Scenario | Expected result |
|---|---|
| ABSENT attendance | No transaction created; tx_id all zeros |
| Insufficient UTXO balance | Transfer rejected, UTXOs unchanged |
| Insufficient Account balance | Transfer rejected |
| Wrong nonce (Account model) | Transaction rejected with mismatch message |
| Cloud rental with high fees | Per-round unprofitable warning printed |
| Block hash verification | Re-computed and compared on chain display |
| Signature verification | Re-computed SHA-256 sig checked on display |

---

## Student Registry

Default students: S001–S005 (Alice, Bob, Carol, David, Eve), course CS301.  
All start with 0 token balance.

---

## Dependencies

- Standard C library (`stdio`, `stdlib`, `string`, `time`, `math`)
- No external libraries — SHA-256 bundled in source