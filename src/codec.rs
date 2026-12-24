//! Compact on-disk encoding of blocks, undo records and unspent outputs.
//!
//! This is a storage format only. Hashes, signatures, P2P messages, RPC replies and the
//! `MAX_BLOCK_BYTES` consensus measurement do not use it.
//!
//! Every record starts with [`TAG`], and integers are fixed-width little-endian. The encoding
//! is lossless for any value, valid or not, because side-chain blocks are stored before full
//! validation.
#![forbid(unsafe_code)]

use crate::storage::{ChainTip, StorageError, UndoData};
use crate::{
    is_valid_address, Block, BlockHeader, OutPoint, Transaction, TxInput, TxOutput, ADDRESS_PREFIX,
};

const TAG: u8 = 1;
/// Canonical `qtmc1` + 40 hex address, stored as its 20 bytes.
const ADDR_CANONICAL: u8 = 0;
/// Any other string, stored as length + UTF-8.
const ADDR_RAW: u8 = 1;

pub(crate) fn encode_block(block: &Block) -> Vec<u8> {
    let h = &block.header;
    let mut out = vec![TAG];
    put_u32(&mut out, h.version);
    put_u64(&mut out, h.height);
    out.extend_from_slice(&h.prev_hash);
    out.extend_from_slice(&h.merkle_root);
    put_u64(&mut out, h.timestamp);
    out.extend_from_slice(&h.target);
    put_u64(&mut out, h.nonce);
    put_len(&mut out, block.transactions.len());
    for tx in &block.transactions {
        put_u32(&mut out, tx.version);
        out.extend_from_slice(&tx.chain_id);
        put_len(&mut out, tx.inputs.len());
        for input in &tx.inputs {
            put_outpoint(&mut out, &input.prev_out);
            put_bytes(&mut out, &input.public_key);
            put_bytes(&mut out, &input.signature);
        }
        put_len(&mut out, tx.outputs.len());
        for output in &tx.outputs {
            put_output(&mut out, output);
        }
    }
    out
}

pub(crate) fn decode_block(bytes: &[u8]) -> Result<Block, StorageError> {
    decode(bytes, "block", |r| {
        let header = BlockHeader {
            version: r.u32()?,
            height: r.u64()?,
            prev_hash: r.array()?,
            merkle_root: r.array()?,
            timestamp: r.u64()?,
            target: r.array()?,
            nonce: r.u64()?,
        };
        let transactions = r.list(|r| {
            Some(Transaction {
                version: r.u32()?,
                chain_id: r.array()?,
                inputs: r.list(|r| {
                    Some(TxInput {
                        prev_out: r.outpoint()?,
                        public_key: r.bytes()?.to_vec(),
                        signature: r.bytes()?.to_vec(),
                    })
                })?,
                outputs: r.list(Reader::output)?,
            })
        })?;
        Some(Block {
            header,
            transactions,
        })
    })
}

pub(crate) fn encode_undo(undo: &UndoData) -> Vec<u8> {
    let mut out = vec![TAG];
    put_len(&mut out, undo.spent_utxos.len());
    for (outpoint, output) in &undo.spent_utxos {
        put_outpoint(&mut out, outpoint);
        put_output(&mut out, output);
    }
    put_len(&mut out, undo.added_outpoints.len());
    for outpoint in &undo.added_outpoints {
        put_outpoint(&mut out, outpoint);
    }
    put_u64(&mut out, undo.prev_tip.height);
    out.extend_from_slice(&undo.prev_tip.hash);
    put_u64(&mut out, undo.prev_total_minted);
    out
}

pub(crate) fn decode_undo(bytes: &[u8]) -> Result<UndoData, StorageError> {
    decode(bytes, "undo", |r| {
        Some(UndoData {
            spent_utxos: r.list(|r| Some((r.outpoint()?, r.output()?)))?,
            added_outpoints: r.list(Reader::outpoint)?,
            prev_tip: ChainTip {
                height: r.u64()?,
                hash: r.array()?,
            },
            prev_total_minted: r.u64()?,
        })
    })
}

pub(crate) fn encode_output(output: &TxOutput) -> Vec<u8> {
    let mut out = vec![TAG];
    put_output(&mut out, output);
    out
}

pub(crate) fn decode_output(bytes: &[u8]) -> Result<TxOutput, StorageError> {
    decode(bytes, "output", |r| r.output())
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Lengths are far below `u32::MAX`: every stored block came through the P2P frame cap or
/// the local miner's block-size limit.
fn put_len(out: &mut Vec<u8>, len: usize) {
    put_u32(out, u32::try_from(len).expect("record length fits in u32"));
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_len(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn put_outpoint(out: &mut Vec<u8>, outpoint: &OutPoint) {
    out.extend_from_slice(&outpoint.txid);
    put_u32(out, outpoint.vout);
}

fn put_output(out: &mut Vec<u8>, output: &TxOutput) {
    put_u64(out, output.value);
    put_u64(out, output.unlock_height);
    let mut raw = [0u8; 20];
    if is_valid_address(&output.address)
        && hex::decode_to_slice(&output.address[ADDRESS_PREFIX.len()..], &mut raw).is_ok()
    {
        out.push(ADDR_CANONICAL);
        out.extend_from_slice(&raw);
    } else {
        out.push(ADDR_RAW);
        put_bytes(out, output.address.as_bytes());
    }
}

fn decode<T>(
    bytes: &[u8],
    what: &'static str,
    f: impl FnOnce(&mut Reader<'_>) -> Option<T>,
) -> Result<T, StorageError> {
    let mut r = Reader { rest: bytes };
    let value = match r.array::<1>() {
        Some([TAG]) => f(&mut r),
        _ => None,
    };
    match value {
        Some(v) if r.rest.is_empty() => Ok(v),
        _ => Err(StorageError::CorruptedRecord(what)),
    }
}

/// Bounds-checked reader: every method returns `None` past the end of the record.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(n)?;
        self.rest = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    /// Grows as items are read, so a damaged count cannot cause a huge allocation.
    fn list<T>(&mut self, mut item: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let count = self.u32()?;
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(item(self)?);
        }
        Some(items)
    }

    fn outpoint(&mut self) -> Option<OutPoint> {
        Some(OutPoint {
            txid: self.array()?,
            vout: self.u32()?,
        })
    }

    fn output(&mut self) -> Option<TxOutput> {
        let value = self.u64()?;
        let unlock_height = self.u64()?;
        let address = match self.array::<1>()? {
            [ADDR_CANONICAL] => format!("{ADDRESS_PREFIX}{}", hex::encode(self.array::<20>()?)),
            [ADDR_RAW] => std::str::from_utf8(self.bytes()?).ok()?.to_owned(),
            _ => return None,
        };
        Some(TxOutput {
            value,
            address,
            unlock_height,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(address: &str) -> TxOutput {
        TxOutput {
            value: u64::MAX,
            address: address.to_owned(),
            unlock_height: 86_400,
        }
    }

    fn sample_block() -> Block {
        let canonical = format!("qtmc1{}", "0a".repeat(20));
        let coinbase = Transaction {
            version: 1,
            chain_id: [7; 32],
            inputs: vec![],
            outputs: vec![output(&canonical)],
        };
        let odd = Transaction {
            version: u32::MAX,
            chain_id: [8; 32],
            inputs: vec![
                TxInput {
                    prev_out: OutPoint { txid: [9; 32], vout: 3 },
                    public_key: vec![5; 1952],
                    signature: vec![6; 3309],
                },
                TxInput {
                    prev_out: OutPoint { txid: [1; 32], vout: u32::MAX },
                    public_key: vec![],
                    signature: vec![1, 2, 3],
                },
            ],
            // Not canonical: must come back byte for byte, or the txid would change.
            outputs: vec![
                output(""),
                output(&canonical.to_uppercase()),
                output(&format!("qtmc1{}", "0A".repeat(20))),
                output("qtmc1\u{e9}\u{1f600}"),
            ],
        };
        Block::new(1, 42, [2; 32], 1_796_000_000, [3; 32], u64::MAX, vec![coinbase, odd])
    }

    #[test]
    fn block_round_trips_exactly_even_with_odd_fields() {
        let block = sample_block();
        let bytes = encode_block(&block);
        let back = decode_block(&bytes).unwrap();
        assert_eq!(back, block);
        assert_eq!(back.hash(), block.hash());
        assert_eq!(crate::compute_merkle_root(&back.transactions), block.header.merkle_root);
    }

    #[test]
    fn undo_and_output_round_trip() {
        let addr = format!("qtmc1{}", "ff".repeat(20));
        let undo = UndoData {
            spent_utxos: vec![(OutPoint { txid: [4; 32], vout: 1 }, output(&addr))],
            added_outpoints: vec![OutPoint { txid: [5; 32], vout: 0 }; 3],
            prev_tip: ChainTip { height: 9, hash: [6; 32] },
            prev_total_minted: 123,
        };
        assert_eq!(decode_undo(&encode_undo(&undo)).unwrap(), undo);
        let out = output(&addr);
        assert_eq!(decode_output(&encode_output(&out)).unwrap(), out);
        assert_eq!(encode_output(&out).len(), 38);
    }

    /// The bytes on disk are a contract with every existing database: changing them needs a
    /// new tag and a conversion.
    #[test]
    fn output_encoding_is_fixed() {
        let out = TxOutput {
            value: 1,
            address: format!("qtmc1{}", "ab".repeat(20)),
            unlock_height: 2,
        };
        let expected = format!("01{}{}00{}", "0100000000000000", "0200000000000000", "ab".repeat(20));
        assert_eq!(hex::encode(encode_output(&out)), expected);
    }

    #[test]
    fn damaged_records_are_errors_not_panics() {
        let bytes = encode_block(&sample_block());
        for len in 0..bytes.len() {
            assert!(decode_block(&bytes[..len]).is_err(), "cut at {len}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode_block(&longer).is_err());
        assert!(decode_block(b"{}").is_err());
        // Transaction count of u32::MAX.
        let mut huge = bytes;
        huge[125..129].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_block(&huge).is_err());
    }
}
