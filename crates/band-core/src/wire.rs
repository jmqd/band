//! Joins and splits arrays of bytes. The compiler checks that the lengths add
//! up.

const FITS: &str = "the lengths add up, as the compiler has checked";

pub(crate) fn join<const A: usize, const B: usize, const N: usize>(
    start: &[u8; A],
    end: &[u8; B],
) -> [u8; N] {
    const { assert!(A + B == N) };
    let mut joined = [0; N];
    let (first, rest) = joined.split_at_mut(A);
    first.copy_from_slice(start);
    rest.copy_from_slice(end);
    joined
}

pub(crate) fn split<const A: usize, const B: usize, const N: usize>(
    joined: &[u8; N],
) -> (&[u8; A], &[u8; B]) {
    const { assert!(A + B == N) };
    let (start, rest) = joined.split_first_chunk().expect(FITS);
    (start, rest.try_into().expect(FITS))
}
