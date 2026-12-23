# File Protection Utility

VirtualWorks Cyber Security Internship, Task 4. Encrypts and decrypts files with a password, using Fernet with a key derived by PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt).

## Setup and use
```
pip install cryptography
python protect.py encrypt test_files/sample_note.txt
python protect.py decrypt test_files/sample_note.txt.enc
python protect.py hash test_files/sample_note.dec.txt
```
Run these in a terminal. Nothing shows while you type the password.

## Hash comparison
| File | Expected SHA-256 | Decrypted SHA-256 | Match |
|---|---|---|---|
| sample_note.txt | `38e9a28d42919a320e03341d9793f5e2d524bea5aea120e7472b3ff491f6e63b` | `38e9a28d42919a320e03341d9793f5e2d524bea5aea120e7472b3ff491f6e63b` | Yes |
| sample_image.png | `cbaa544c1a4a8c1d98b076bbe3b93249f78d235f04bbf9fc965ad2f86351f241` | `cbaa544c1a4a8c1d98b076bbe3b93249f78d235f04bbf9fc965ad2f86351f241` | Yes |
| sample_table.csv | `e574ed4048df9c03d0c07c92b5169f1e92a640650dc61965fdfeea1a408f79b1` | `e574ed4048df9c03d0c07c92b5169f1e92a640650dc61965fdfeea1a408f79b1` | Yes |

## Wrong password and tampering
| Test | Message | Output file created |
|---|---|---|
| Wrong password | Wrong password, or the file is damaged. Nothing was written. | No |
| One changed byte in the .enc file | Same message | No |

## Security notes
- The password and key are never stored. A forgotten password cannot be recovered.
- Existing files are never overwritten, and originals are not deleted.
- The `.enc` file name still reveals the original name.
- A weak password can still be guessed; use a long one.
- Files are read fully into memory, so very large files are not suitable.
- Use only the supplied test files or other non-private data for this exercise.
