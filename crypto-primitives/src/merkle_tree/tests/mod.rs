#[cfg(feature = "constraints")]
mod constraints;
mod test_utils;

mod bytes_mt_tests {

    use crate::{crh::*, merkle_tree::*};
    use ark_ed_on_bls12_381::EdwardsProjective as JubJub;
    use ark_ff::BigInteger256;
    use ark_std::{iter::zip, test_rng, UniformRand};

    #[derive(Clone)]
    pub(super) struct Window4x256;
    impl pedersen::Window for Window4x256 {
        const WINDOW_SIZE: usize = 4;
        const NUM_WINDOWS: usize = 256;
    }

    type LeafH = pedersen::CRH<JubJub, Window4x256>;
    type CompressH = pedersen::TwoToOneCRH<JubJub, Window4x256>;

    struct JubJubMerkleTreeParams;

    impl Config for JubJubMerkleTreeParams {
        type Leaf = [u8];

        type LeafDigest = <LeafH as CRHScheme>::Output;
        type LeafInnerDigestConverter = ByteDigestConverter<Self::LeafDigest>;
        type InnerDigest = <CompressH as TwoToOneCRHScheme>::Output;

        type LeafHash = LeafH;
        type TwoToOneHash = CompressH;
    }
    type JubJubMerkleTree = MerkleTree<JubJubMerkleTreeParams>;

    /// Pedersen only takes bytes as leaf, so we use `ToBytes` trait.
    fn merkle_tree_test<L: CanonicalSerialize>(leaves: &[L], update_query: &[(usize, L)]) -> () {
        let mut rng = ark_std::test_rng();

        let mut leaves: Vec<_> = leaves
            .iter()
            .map(|leaf| crate::to_uncompressed_bytes!(leaf).unwrap())
            .collect();

        let leaf_crh_params = <LeafH as CRHScheme>::setup(&mut rng).unwrap();
        let two_to_one_params = <CompressH as TwoToOneCRHScheme>::setup(&mut rng).unwrap();

        let mut tree =
            JubJubMerkleTree::new(&leaf_crh_params, &two_to_one_params, &leaves).unwrap();

        let mut root = tree.root();
        // test merkle tree functionality without update
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.generate_proof(i).unwrap();
            assert!(proof
                .verify(&leaf_crh_params, &two_to_one_params, &root, leaf.as_slice())
                .unwrap());
        }

        // test the merkle tree multi-proof functionality
        let mut multi_proof = tree
            .generate_multi_proof((0..leaves.len()).collect::<Vec<_>>())
            .unwrap();

        assert!(multi_proof
            .verify(&leaf_crh_params, &two_to_one_params, &root, leaves.clone())
            .unwrap());

        // test merkle tree update functionality
        for (i, v) in update_query {
            let v = crate::to_uncompressed_bytes!(v).unwrap();
            tree.update(*i, &v).unwrap();
            leaves[*i] = v.clone();
        }
        // update the root
        root = tree.root();
        // verify again
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.generate_proof(i).unwrap();
            assert!(proof
                .verify(&leaf_crh_params, &two_to_one_params, &root, leaf.as_slice())
                .unwrap());
        }

        // test the merkle tree multi-proof functionality again
        multi_proof = tree
            .generate_multi_proof((0..leaves.len()).collect::<Vec<_>>())
            .unwrap();

        assert!(multi_proof
            .verify(&leaf_crh_params, &two_to_one_params, &root, leaves.clone())
            .unwrap());
    }

    #[test]
    fn good_root_test() {
        let mut rng = test_rng();

        let mut leaves = Vec::new();
        for _ in 0..2u8 {
            leaves.push(BigInteger256::rand(&mut rng));
        }
        merkle_tree_test(
            &leaves,
            &vec![
                (0, BigInteger256::rand(&mut rng)),
                (1, BigInteger256::rand(&mut rng)),
            ],
        );

        let mut leaves = Vec::new();
        for _ in 0..4u8 {
            leaves.push(BigInteger256::rand(&mut rng));
        }
        merkle_tree_test(&leaves, &vec![(3, BigInteger256::rand(&mut rng))]);

        let mut leaves = Vec::new();
        for _ in 0..128u8 {
            leaves.push(BigInteger256::rand(&mut rng));
        }
        merkle_tree_test(
            &leaves,
            &vec![
                (2, BigInteger256::rand(&mut rng)),
                (3, BigInteger256::rand(&mut rng)),
                (5, BigInteger256::rand(&mut rng)),
                (111, BigInteger256::rand(&mut rng)),
                (127, BigInteger256::rand(&mut rng)),
            ],
        );
    }

    #[test]
    fn multi_proof_dissection_test() {
        let mut rng = test_rng();

        let mut leaves = Vec::new();
        for _ in 0..8u8 {
            leaves.push(BigInteger256::rand(&mut rng));
        }
        assert_eq!(leaves.len(), 8);

        let serialized_leaves: Vec<_> = leaves
            .iter()
            .map(|leaf| crate::to_uncompressed_bytes!(leaf).unwrap())
            .collect();

        let leaf_crh_params = <LeafH as CRHScheme>::setup(&mut rng).unwrap();
        let two_to_one_params = <CompressH as TwoToOneCRHScheme>::setup(&mut rng).unwrap();

        let tree = JubJubMerkleTree::new(&leaf_crh_params, &two_to_one_params, &serialized_leaves)
            .unwrap();

        let mut proofs = Vec::with_capacity(leaves.len());

        for (i, _) in leaves.iter().enumerate() {
            proofs.push(tree.generate_proof(i).unwrap());
        }

        let multi_proof = tree
            .generate_multi_proof((0..leaves.len()).collect::<Vec<_>>())
            .unwrap();

        // test compression theretical prefix lengths for size 8 Tree:
        // we should send 6 hashes instead of 2*8 = 16
        let theoretical_prefix_lengths = vec![0, 2, 1, 2, 0, 2, 1, 2];

        for (comp_len, exp_len) in zip(
            &multi_proof.auth_paths_prefix_lenghts,
            &theoretical_prefix_lengths,
        ) {
            assert_eq!(comp_len, exp_len);
        }

        // test that the compressed paths can expand to expected len
        for (prefix_len, suffix) in zip(
            &multi_proof.auth_paths_prefix_lenghts,
            &multi_proof.auth_paths_suffixes,
        ) {
            assert_eq!(prefix_len + suffix.len(), proofs[0].auth_path.len());
        }
    }
}

mod field_mt_tests {
    use crate::{
        crh::poseidon,
        merkle_tree::{
            tests::test_utils::poseidon_parameters, Config, IdentityDigestConverter, MerkleTree,
            MultiPath,
        },
    };
    use ark_std::{test_rng, One, UniformRand};

    type F = ark_ed_on_bls12_381::Fr;
    type H = poseidon::CRH<F>;
    type TwoToOneH = poseidon::TwoToOneCRH<F>;

    struct FieldMTConfig;
    impl Config for FieldMTConfig {
        type Leaf = [F];
        type LeafDigest = F;
        type LeafInnerDigestConverter = IdentityDigestConverter<F>;
        type InnerDigest = F;
        type LeafHash = H;
        type TwoToOneHash = TwoToOneH;
    }

    type FieldMT = MerkleTree<FieldMTConfig>;

    fn merkle_tree_test(leaves: &[Vec<F>], update_query: &[(usize, Vec<F>)]) -> () {
        let mut leaves = leaves.to_vec();
        let leaf_crh_params = poseidon_parameters();
        let two_to_one_params = leaf_crh_params.clone();

        let mut tree = FieldMT::new(&leaf_crh_params, &two_to_one_params, &leaves).unwrap();

        let mut root = tree.root();

        // test merkle tree functionality without update
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.generate_proof(i).unwrap();
            assert!(proof
                .verify(&leaf_crh_params, &two_to_one_params, &root, leaf.as_slice())
                .unwrap());
        }

        // test the merkle tree multi-proof functionality
        let mut multi_proof = tree
            .generate_multi_proof((0..leaves.len()).collect::<Vec<_>>())
            .unwrap();

        assert!(multi_proof
            .verify(&leaf_crh_params, &two_to_one_params, &root, leaves.clone())
            .unwrap());

        {
            // wrong root should lead to error but do not panic
            let wrong_root = root + F::one();
            let proof = tree.generate_proof(0).unwrap();
            assert!(!proof
                .verify(
                    &leaf_crh_params,
                    &two_to_one_params,
                    &wrong_root,
                    leaves[0].as_slice()
                )
                .unwrap());

            // test the merkle tree multi-proof functionality
            let multi_proof = tree
                .generate_multi_proof((0..leaves.len()).collect::<Vec<_>>())
                .unwrap();

            assert!(!multi_proof
                .verify(
                    &leaf_crh_params,
                    &two_to_one_params,
                    &wrong_root,
                    leaves.clone()
                )
                .unwrap());
        }

        // test merkle tree update functionality
        for (i, v) in update_query {
            tree.update(*i, v).unwrap();
            leaves[*i] = v.to_vec();
        }

        // update the root
        root = tree.root();

        // verify again
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.generate_proof(i).unwrap();
            assert!(proof
                .verify(&leaf_crh_params, &two_to_one_params, &root, leaf.as_slice())
                .unwrap());
        }

        multi_proof = tree
            .generate_multi_proof((0..leaves.len()).collect::<Vec<_>>())
            .unwrap();

        assert!(multi_proof
            .verify(&leaf_crh_params, &two_to_one_params, &root, leaves.clone())
            .unwrap());
    }

    #[test]
    fn good_root_test() {
        let mut rng = test_rng();
        let mut rand_leaves = || (0..3).map(|_| F::rand(&mut rng)).collect();

        let mut leaves: Vec<Vec<_>> = Vec::new();
        for _ in 0..128u8 {
            leaves.push(rand_leaves())
        }
        merkle_tree_test(
            &leaves,
            &vec![
                (2, rand_leaves()),
                (3, rand_leaves()),
                (5, rand_leaves()),
                (111, rand_leaves()),
                (127, rand_leaves()),
            ],
        )
    }

    fn rand_tree(num_leaves: usize) -> (FieldMT, Vec<Vec<F>>) {
        let mut rng = test_rng();
        let leaves: Vec<Vec<F>> = (0..num_leaves)
            .map(|_| (0..3).map(|_| F::rand(&mut rng)).collect())
            .collect();
        let params = poseidon_parameters();
        let tree = FieldMT::new(&params, &params, &leaves).unwrap();
        (tree, leaves)
    }

    /// Replacing any single opened leaf with a different value must make the
    /// multi-proof fail, regardless of the position of that leaf in the proof.
    #[test]
    fn multi_proof_rejects_wrong_leaf() {
        let params = poseidon_parameters();
        let (tree, leaves) = rand_tree(16);
        let root = tree.root();
        let wrong_leaf = vec![F::one(); 3];

        let index_sets: [&[usize]; 5] = [
            &[0, 1],
            &[0, 5],
            &[2, 3, 9],
            &[0, 15],
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        ];

        for indexes in index_sets {
            let multi_proof = tree.generate_multi_proof(indexes.to_vec()).unwrap();
            let opened: Vec<Vec<F>> = indexes.iter().map(|i| leaves[*i].clone()).collect();
            assert!(multi_proof
                .verify(&params, &params, &root, opened.clone())
                .unwrap());

            for pos in 0..indexes.len() {
                let mut tampered = opened.clone();
                tampered[pos] = wrong_leaf.clone();
                assert!(
                    !multi_proof
                        .verify(&params, &params, &root, tampered)
                        .unwrap(),
                    "accepted a wrong leaf at position {pos} of indexes {indexes:?}"
                );
            }
        }
    }

    /// Appending an opening for a leaf that is not in the tree to an otherwise
    /// valid multi-proof must make the multi-proof fail.
    #[test]
    fn multi_proof_rejects_appended_forged_opening() {
        let params = poseidon_parameters();
        let (tree, leaves) = rand_tree(16);
        let root = tree.root();
        let wrong_leaf = vec![F::one(); 3];

        for forged_index in 0..16 {
            let mut multi_proof = tree.generate_multi_proof([0]).unwrap();
            let path_len = multi_proof.auth_paths_suffixes[0].len();

            // reuse the whole previous path, add no new sibling
            multi_proof.leaf_indexes.push(forged_index);
            multi_proof.leaf_siblings_hashes.push(F::one());
            multi_proof.auth_paths_prefix_lenghts.push(path_len);
            multi_proof.auth_paths_suffixes.push(Vec::new());

            assert!(
                !multi_proof
                    .verify(
                        &params,
                        &params,
                        &root,
                        [leaves[0].clone(), wrong_leaf.clone()]
                    )
                    .unwrap(),
                "accepted a forged opening at index {forged_index}"
            );
        }
    }

    /// The same leaf index opened twice must be accepted only if both
    /// openings are for the actual leaf.
    #[test]
    fn multi_proof_duplicate_index() {
        let params = poseidon_parameters();
        let (tree, leaves) = rand_tree(16);
        let root = tree.root();
        let wrong_leaf = vec![F::one(); 3];

        let mut multi_proof = tree.generate_multi_proof([6]).unwrap();
        let path_len = multi_proof.auth_paths_suffixes[0].len();
        multi_proof.leaf_indexes.push(6);
        multi_proof
            .leaf_siblings_hashes
            .push(multi_proof.leaf_siblings_hashes[0]);
        multi_proof.auth_paths_prefix_lenghts.push(path_len);
        multi_proof.auth_paths_suffixes.push(Vec::new());

        assert!(multi_proof
            .verify(
                &params,
                &params,
                &root,
                [leaves[6].clone(), leaves[6].clone()]
            )
            .unwrap());
        assert!(!multi_proof
            .verify(&params, &params, &root, [leaves[6].clone(), wrong_leaf])
            .unwrap());
    }

    /// Openings whose decoded authentication paths do not all have the same
    /// length must be rejected without panicking.
    #[test]
    fn multi_proof_rejects_inconsistent_path_lengths() {
        let params = poseidon_parameters();
        let (tree, leaves) = rand_tree(16);
        let root = tree.root();
        let opened = [leaves[0].clone(), leaves[5].clone()];

        let honest = tree.generate_multi_proof([0, 5]).unwrap();
        assert!(honest
            .verify(&params, &params, &root, opened.clone())
            .unwrap());

        // second path too short
        let mut short = honest.clone();
        short.auth_paths_suffixes[1].pop();
        assert!(!short
            .verify(&params, &params, &root, opened.clone())
            .unwrap());

        // second path too long
        let mut long = honest.clone();
        long.auth_paths_suffixes[1].push(F::one());
        assert!(!long
            .verify(&params, &params, &root, opened.clone())
            .unwrap());

        // first path too long because of a non-zero prefix length
        let mut long_first = honest.clone();
        long_first.auth_paths_prefix_lenghts[0] = 1;
        assert!(!long_first
            .verify(&params, &params, &root, opened.clone())
            .unwrap());
    }

    /// A leaf index that is outside of the tree must be rejected, even if its
    /// low bits are the index of the opened leaf.
    #[test]
    fn proof_rejects_out_of_range_leaf_index() {
        let params = poseidon_parameters();

        for num_leaves in [2usize, 16] {
            let (tree, leaves) = rand_tree(num_leaves);
            let root = tree.root();

            for index in [0, num_leaves - 1] {
                let honest = tree.generate_proof(index).unwrap();
                // the last index of the tree is accepted ...
                assert!(honest
                    .verify(&params, &params, &root, leaves[index].as_slice())
                    .unwrap());

                // ... but no index beyond it
                for offset in [
                    num_leaves,
                    2 * num_leaves,
                    3 * num_leaves,
                    1 << 40,
                    1 << (usize::BITS - 1),
                    usize::MAX - (num_leaves - 1),
                ] {
                    let mut proof = honest.clone();
                    proof.leaf_index = index + offset;
                    assert!(
                        !proof
                            .verify(&params, &params, &root, leaves[index].as_slice())
                            .unwrap(),
                        "accepted leaf index {index} + {offset} in a tree of {num_leaves} leaves"
                    );
                }
            }
        }
    }

    /// A leaf index that is outside of the tree must be rejected, even if its
    /// low bits are the index of the opened leaf.
    #[test]
    fn multi_proof_rejects_out_of_range_leaf_index() {
        let params = poseidon_parameters();

        for num_leaves in [2usize, 16] {
            let (tree, leaves) = rand_tree(num_leaves);
            let root = tree.root();
            let verify = |proof: &MultiPath<FieldMTConfig>, leaves: &[Vec<F>]| {
                proof
                    .verify(&params, &params, &root, leaves.to_vec())
                    .unwrap()
            };

            // offsets that leave the low bits of the index unchanged
            let offsets = [
                num_leaves,
                2 * num_leaves,
                3 * num_leaves,
                1 << 40,
                1 << (usize::BITS - 1),
                usize::MAX - (num_leaves - 1),
            ];

            for index in [0, num_leaves - 1] {
                let opened = [leaves[index].clone()];
                let honest = tree.generate_multi_proof([index]).unwrap();
                // the last index of the tree is accepted ...
                assert!(verify(&honest, &opened));

                // ... but no index beyond it
                for offset in offsets {
                    let mut proof = honest.clone();
                    proof.leaf_indexes[0] = index + offset;
                    assert!(
                        !verify(&proof, &opened),
                        "accepted leaf index {index} + {offset} in a tree of {num_leaves} leaves"
                    );
                }
            }

            // out-of-range indexes in later openings, which can share nodes
            // with the previous ones
            let indexes = [0, num_leaves - 1];
            let opened = [leaves[indexes[0]].clone(), leaves[indexes[1]].clone()];
            let honest = tree.generate_multi_proof(indexes).unwrap();
            assert!(verify(&honest, &opened));
            for offset in offsets {
                let mut proof = honest.clone();
                proof.leaf_indexes[1] += offset;
                assert!(!verify(&proof, &opened));

                let mut proof = honest.clone();
                proof.leaf_indexes[0] += offset;
                proof.leaf_indexes[1] += offset;
                assert!(!verify(&proof, &opened));
            }
        }
    }

    /// Malformed multi-proofs, and a number of leaves that differs from the
    /// number of openings, must be rejected without panicking.
    #[test]
    fn multi_proof_rejects_malformed_input() {
        let params = poseidon_parameters();
        let (tree, leaves) = rand_tree(16);
        let root = tree.root();
        let opened = [leaves[0].clone(), leaves[5].clone()];

        let honest = tree.generate_multi_proof([0, 5]).unwrap();
        let path_len = honest.auth_paths_suffixes[0].len();
        let verify = |proof: &MultiPath<FieldMTConfig>, leaves: &[Vec<F>]| {
            proof
                .verify(&params, &params, &root, leaves.to_vec())
                .unwrap()
        };
        assert!(verify(&honest, &opened));

        // no opening at all
        assert!(!verify(&MultiPath::default(), &[]));
        assert!(!verify(&tree.generate_multi_proof([]).unwrap(), &[]));

        // components of different lengths
        let mut proof = honest.clone();
        proof.leaf_indexes.push(7);
        assert!(!verify(&proof, &opened));
        let mut proof = honest.clone();
        proof.leaf_indexes.pop();
        assert!(!verify(&proof, &opened));
        let mut proof = honest.clone();
        proof.leaf_siblings_hashes.pop();
        assert!(!verify(&proof, &opened));
        let mut proof = honest.clone();
        proof.auth_paths_prefix_lenghts.pop();
        assert!(!verify(&proof, &opened));
        let mut proof = honest.clone();
        proof.auth_paths_suffixes.pop();
        assert!(!verify(&proof, &opened));

        // too few and too many leaves
        assert!(!verify(&honest, &opened[..1]));
        assert!(!verify(&honest, &[]));
        let mut too_many = opened.to_vec();
        too_many.push(leaves[6].clone());
        assert!(!verify(&honest, &too_many));

        // prefix longer than the previous path
        for prefix_len in [path_len + 1, usize::MAX] {
            let mut proof = honest.clone();
            proof.auth_paths_prefix_lenghts[1] = prefix_len;
            assert!(!verify(&proof, &opened));
            proof.auth_paths_suffixes[1].clear();
            assert!(!verify(&proof, &opened));
        }
    }
}

mod poseidon_config_tests {
    use crate::merkle_tree::{
        configs::PoseidonMerkleConfig, tests::test_utils::poseidon_parameters, MerkleTree,
    };
    use ark_std::{test_rng, UniformRand};

    type F = ark_ed_on_bls12_381::Fr;
    type MT = MerkleTree<PoseidonMerkleConfig<F>>;

    #[test]
    fn poseidon_merkle_config_prove_verify() {
        let mut rng = test_rng();
        let leaves: Vec<Vec<F>> = (0..8)
            .map(|_| (0..3).map(|_| F::rand(&mut rng)).collect())
            .collect();

        let params = poseidon_parameters();
        let tree = MT::new(&params, &params, &leaves).unwrap();
        let root = tree.root();

        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.generate_proof(i).unwrap();
            assert!(proof
                .verify(&params, &params, &root, leaf.as_slice())
                .unwrap());
        }
    }
}

#[cfg(feature = "blake3")]
mod blake3_config_tests {
    use crate::merkle_tree::{configs::Blake3MerkleConfig, MerkleTree};
    use ark_std::{test_rng, UniformRand};

    type F = ark_ed_on_bls12_381::Fr;
    type MT = MerkleTree<Blake3MerkleConfig<F>>;

    #[test]
    fn blake3_merkle_config_prove_verify() {
        let mut rng = test_rng();
        let leaves: Vec<Vec<F>> = (0..8)
            .map(|_| (0..3).map(|_| F::rand(&mut rng)).collect())
            .collect();

        let tree = MT::new(&(), &(), &leaves).unwrap();
        let root = tree.root();

        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.generate_proof(i).unwrap();
            assert!(proof.verify(&(), &(), &root, leaf.as_slice()).unwrap());
        }
    }
}
