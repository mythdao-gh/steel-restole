// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {EIP712} from "openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "openzeppelin/contracts/utils/cryptography/ECDSA.sol";

import {IBoard} from "../src/batchhard/IBoard.sol";
import {IBatchHard, IVerifier} from "../src/batchhard/IBatchHard.sol";
import {BatchHard} from "../src/batchhard/BatchHard.sol";
import {BatchHardFactory} from "../src/batchhard/BatchHardFactory.sol";
import {DirectVerifier, ZkVerifier, IBatchPolicy} from "../src/batchhard/BatchHardVerifiers.sol";
import {CallProofDirect, ICallProof} from "../src/CallProof.sol";

/// @notice A minimal Board that verifies real EIP-712 `postBySig` signatures (same domain and
///         typehash as blohard's Board) and hands out sequential ids.
contract MockBoard is IBoard, EIP712 {
    bytes32 public constant POST_TYPEHASH = keccak256(
        "Post(address author,bytes32 contentHash,uint64 parentId,address replyGate,uint256 nonce,uint256 deadline)"
    );

    uint64 private _nextId = 1;
    mapping(uint64 => address) public authorOf;
    mapping(uint64 => bytes32) public contentHashOf;
    mapping(address => mapping(uint256 => bool)) public usedNonce;

    constructor() EIP712("Board", "1") {}

    function post(bytes32 contentHash, uint64 parentId, address replyGate, bytes calldata)
        external
        returns (uint64 id)
    {
        id = _nextId++;
        authorOf[id] = msg.sender;
        contentHashOf[id] = contentHash;
        emit Posted(msg.sender, parentId, address(0), id, contentHash, replyGate);
    }

    struct PostArgs {
        address author;
        bytes32 contentHash;
        uint64 parentId;
        address replyGate;
        uint256 nonce;
        uint256 deadline;
        bytes sig;
    }

    function postBySig(
        address author_,
        bytes32 contentHash_,
        uint64 parentId_,
        address replyGate_,
        uint256 nonce_,
        uint256 deadline_,
        bytes calldata sig_,
        bytes calldata
    ) external returns (uint64 id) {
        PostArgs memory a = PostArgs(author_, contentHash_, parentId_, replyGate_, nonce_, deadline_, sig_);
        require(block.timestamp <= a.deadline, "expired");
        require(!usedNonce[a.author][a.nonce], "nonce");
        _checkSig(a);
        usedNonce[a.author][a.nonce] = true;
        id = _nextId++;
        authorOf[id] = a.author;
        contentHashOf[id] = a.contentHash;
        emit Posted(a.author, a.parentId, address(0), id, a.contentHash, a.replyGate);
    }

    function _checkSig(PostArgs memory a) internal view {
        bytes32 structHash = keccak256(
            abi.encode(POST_TYPEHASH, a.author, a.contentHash, a.parentId, a.replyGate, a.nonce, a.deadline)
        );
        bytes32 digest = _hashTypedDataV4(structHash);
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, a.sig);
        require(err == ECDSA.RecoverError.NoError && recovered == a.author, "signer");
    }

    function checkReply(uint64, address, bytes calldata) external pure returns (address) {
        return address(0);
    }

    function getMessage(uint64 id)
        external
        view
        returns (address author, uint64 parentId, uint32 timestamp, bytes32 contentHash)
    {
        return (authorOf[id], 0, 0, contentHashOf[id]);
    }

    function nextId() external view returns (uint64) {
        return _nextId;
    }

    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparatorV4();
    }
}

/// @notice A batch policy that accepts every batch (a stub for the seam tests).
contract AllowAllPolicy is IBatchPolicy {
    function check(address, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// @notice A batch policy that rejects every batch.
contract RejectAllPolicy is IBatchPolicy {
    function check(address, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// @notice A verifier that returns a fixed verdict (a stub for the seam tests).
contract StubVerifier is IVerifier {
    bool public ok;

    function setOk(bool v) external {
        ok = v;
    }

    function verify(address, bytes calldata, bytes calldata) external view returns (IBatchHard.Verdict memory) {
        return IBatchHard.Verdict({ok: ok, verifierId: keccak256("stub")});
    }
}

/// @notice A batch policy that asks the Board's own `checkReply` view call for each post.
/// @dev This is the non-ZK "expensive verification" shape: one view call per post, executed in
///      the caller's transaction by `DirectVerifier`, or proven elsewhere by `ZkVerifier`.
contract CheckReplyPolicy is IBatchPolicy {
    function check(address board, bytes calldata posts) external view returns (bool) {
        IBatchHard.Post[] memory ps = abi.decode(posts, (IBatchHard.Post[]));
        IBoard b = IBoard(board);
        for (uint256 i = 0; i < ps.length; i++) {
            try b.checkReply(ps[i].parentId, ps[i].author, ps[i].gateData) returns (address) {
                // admissible
            } catch {
                return false;
            }
        }
        return true;
    }
}

contract BatchHardTest is Test {
    MockBoard internal board;
    BatchHardFactory internal factory;
    BatchHard internal batchhard;
    address internal owner = address(0x0A11);
    address internal submitter = address(0x5b);

    uint256 internal constant SIGNER_PK = 0xA11CE;
    address internal author;

    uint256 internal constant FEE_CAP = 1 ether;

    function setUp() public {
        board = new MockBoard();
        BatchHard impl = new BatchHard();
        factory = new BatchHardFactory(address(impl));
        address proxy = factory.create(address(board), address(0), owner);
        batchhard = BatchHard(payable(proxy));
        author = vm.addr(SIGNER_PK);
        vm.deal(submitter, 100 ether);
    }

    function _signPost(
        uint256 pk,
        bytes32 contentHash,
        uint64 parentId,
        address replyGate,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(board.POST_TYPEHASH(), vm.addr(pk), contentHash, parentId, replyGate, nonce, deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", board.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _post(
        uint256 nonce,
        uint256 fee,
        bytes32 contentHash
    ) internal view returns (IBatchHard.Post memory) {
        uint256 deadline = block.timestamp + 1000;
        bytes memory sig = _signPost(SIGNER_PK, contentHash, 0, address(0), nonce, deadline);
        return IBatchHard.Post({
            author: author,
            contentHash: contentHash,
            parentId: 0,
            replyGate: address(0),
            nonce: nonce,
            deadline: deadline,
            sig: sig,
            gateData: hex"",
            fee: fee,
            blobVersionedHash: bytes32(0)
        });
    }

    // ---- the batch: verify -> submit -> forward -------------------------------------------

    /// One transaction lands N signed posts and forwards the total fee to the submitter.
    function test_postBatch_landsAllPostsInOneTransaction() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](3);
        posts[0] = _post(1, 0.01 ether, keccak256("post-1"));
        posts[1] = _post(2, 0.02 ether, keccak256("post-2"));
        posts[2] = _post(3, 0.03 ether, keccak256("post-3"));
        uint256 total = 0.06 ether;

        uint256 submitterBefore = submitter.balance;
        vm.prank(submitter);
        (uint64[] memory ids, uint256 totalFees) =
            batchhard.postBatch{value: total}(posts, hex"", address(0), FEE_CAP);

        assertEq(ids.length, 3);
        assertEq(ids[0], 1);
        assertEq(ids[1], 2);
        assertEq(ids[2], 3);
        assertEq(totalFees, total);
        // fees forwarded to the submitter, and the batch cost no net fee value
        assertEq(submitter.balance, submitterBefore, "submitter paid and got the fees back");
        // the posts landed: ids 1..3 belong to author with the right content hashes
        assertEq(board.authorOf(1), author);
        assertEq(board.contentHashOf(2), keccak256("post-2"));
        assertEq(board.authorOf(3), author);
        assertEq(board.nextId(), 4);
    }

    /// A wrong-returning verifier rejects the whole batch (nothing lands).
    function test_postBatch_unverifiedBatchReverts() public {
        StubVerifier stub = new StubVerifier();
        stub.setOk(false);
        vm.prank(owner);
        batchhard.setVerifier(address(stub), true);

        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256("p"));
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatch{value: 0}(posts, hex"01", address(stub), FEE_CAP);
        assertEq(board.nextId(), 1, "no post landed");
    }

    /// A verified batch (stub says ok) lands its posts.
    function test_postBatch_verifiedBatchLands() public {
        StubVerifier stub = new StubVerifier();
        stub.setOk(true);
        vm.prank(owner);
        batchhard.setVerifier(address(stub), true);

        IBatchHard.Post[] memory posts = new IBatchHard.Post[](2);
        posts[0] = _post(1, 0, keccak256("a"));
        posts[1] = _post(2, 0, keccak256("b"));
        vm.prank(submitter);
        (uint64[] memory ids,) = batchhard.postBatch{value: 0}(posts, hex"01", address(stub), FEE_CAP);
        assertEq(ids.length, 2);
        assertEq(board.nextId(), 3);
    }

    /// The registered verifier is required: an unregistered verifier is refused.
    function test_postBatch_unregisteredVerifierReverts() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256("x"));
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatch{value: 0}(posts, hex"01", address(0xdead), FEE_CAP);
    }

    /// The per-post fee cap is enforced.
    function test_postBatch_feeCapEnforced() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 2 ether, keccak256("x"));
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatch{value: 2 ether}(posts, hex"", address(0), FEE_CAP);
    }

    /// msg.value must cover the fees.
    function test_postBatch_insufficientFeeValueReverts() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0.5 ether, keccak256("x"));
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatch{value: 0.4 ether}(posts, hex"", address(0), FEE_CAP);
    }

    /// An overpayment is refunded.
    function test_postBatch_refundsOverpayment() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0.1 ether, keccak256("x"));
        uint256 before = submitter.balance;
        vm.prank(submitter);
        batchhard.postBatch{value: 1 ether}(posts, hex"", address(0), FEE_CAP);
        // net: paid 1 ether, got 0.1 fee + 0.9 refund back
        assertEq(submitter.balance, before, "overpayment refunded");
    }

    /// An empty batch is refused.
    function test_postBatch_emptyReverts() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](0);
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatch{value: 0}(posts, hex"", address(0), FEE_CAP);
    }

    // ---- permissionless build: owner = address(0) from creation --------------------------

    /// `createPermissionless` initializes with owner = 0: no upgrades, no verifier swaps.
    function test_permissionlessBuild_hasNoOwnerFromCreation() public {
        address proxy = factory.createPermissionless(address(board), address(0));
        BatchHard bh = BatchHard(payable(proxy));
        assertEq(bh.owner(), address(0), "permissionless build has no owner");

        // nobody can register a verifier — not the factory, not a random caller
        vm.prank(address(this));
        vm.expectRevert();
        bh.setVerifier(address(0xdead), true);
        vm.prank(owner);
        vm.expectRevert();
        bh.setVerifier(address(0xdead), true);

        // nobody can upgrade
        BatchHard newImpl = new BatchHard();
        vm.prank(owner);
        vm.expectRevert();
        bh.upgradeToAndCall(address(newImpl), hex"");
    }

    /// An owned build lets its owner register verifiers and upgrade.
    function test_ownedBuild_ownerCanSetVerifierAndUpgrade() public {
        assertEq(batchhard.owner(), owner);
        StubVerifier stub = new StubVerifier();
        vm.prank(owner);
        batchhard.setVerifier(address(stub), true);
        assertTrue(batchhard.isVerifier(address(stub)));

        // non-owner cannot
        vm.prank(address(0xbad));
        vm.expectRevert();
        batchhard.setVerifier(address(stub), false);

        // owner can upgrade
        BatchHard newImpl = new BatchHard();
        vm.prank(owner);
        batchhard.upgradeToAndCall(address(newImpl), hex"");
    }

    /// After renounce, even the owner cannot act.
    function test_ownedBuild_renounceThenNoOwnerPowers() public {
        vm.prank(owner);
        batchhard.renounceOwnership();
        assertEq(batchhard.owner(), address(0));
        vm.prank(owner);
        vm.expectRevert();
        batchhard.setVerifier(address(0xdead), true);
    }

    /// The factory is permissionless: any caller can create a build.
    function test_factory_isPermissionless() public {
        vm.prank(address(0xbeef));
        address proxy = factory.create(address(board), address(0), address(0xbeef));
        assertEq(BatchHard(payable(proxy)).owner(), address(0xbeef));
        // and a permissionless one from the same caller
        vm.prank(address(0xbeef));
        address p2 = factory.createPermissionless(address(board), address(0));
        assertEq(BatchHard(payable(p2)).owner(), address(0));
    }

    // ---- the verifier seam: non-ZK vs zk-shaped ------------------------------------------

    /// The direct verifier rejects when the policy rejects (batch reverts, nothing lands).
    function test_directVerifier_rejectsWhenPolicyRejects() public {
        RejectAllPolicy policy = new RejectAllPolicy();
        CallProofDirect direct = new CallProofDirect();
        DirectVerifier v = new DirectVerifier(address(policy), ICallProof(address(direct)));
        vm.prank(owner);
        batchhard.setVerifier(address(v), true);

        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256("y"));
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatch{value: 0}(posts, hex"", address(v), FEE_CAP);
    }

    /// Registering the direct verifier and using it: the batch lands.
    function test_directVerifier_registeredAcceptLands() public {
        AllowAllPolicy policy = new AllowAllPolicy();
        CallProofDirect direct = new CallProofDirect();
        DirectVerifier v = new DirectVerifier(address(policy), ICallProof(address(direct)));
        vm.prank(owner);
        batchhard.setVerifier(address(v), true);

        IBatchHard.Post[] memory posts = new IBatchHard.Post[](2);
        posts[0] = _post(1, 0, keccak256("y1"));
        posts[1] = _post(2, 0, keccak256("y2"));
        vm.prank(submitter);
        (uint64[] memory ids,) = batchhard.postBatch{value: 0}(posts, hex"", address(v), FEE_CAP);
        assertEq(ids.length, 2);
        assertEq(board.nextId(), 3);
    }

    /// The direct verifier refuses a non-empty proof (it is the no-proof path).
    function test_directVerifier_rejectsProof() public {
        AllowAllPolicy policy = new AllowAllPolicy();
        CallProofDirect direct = new CallProofDirect();
        DirectVerifier v = new DirectVerifier(address(policy), ICallProof(address(direct)));
        vm.prank(owner);
        batchhard.setVerifier(address(v), true);

        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256("y"));
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatch{value: 0}(posts, hex"deadbeef", address(v), FEE_CAP);
    }

    /// A policy that makes a real Board view call (`checkReply`) per post — the non-ZK
    /// "expensive verification" case. The direct verifier executes it; a batch with admissible
    /// posts lands.
    function test_directVerifier_policyCallsBoardCheckReply() public {
        // the MockBoard's checkReply always returns address(0) (admissible)
        CheckReplyPolicy policy = new CheckReplyPolicy();
        CallProofDirect direct = new CallProofDirect();
        DirectVerifier v = new DirectVerifier(address(policy), ICallProof(address(direct)));
        vm.prank(owner);
        batchhard.setVerifier(address(v), true);

        IBatchHard.Post[] memory posts = new IBatchHard.Post[](2);
        posts[0] = _post(1, 0, keccak256("z1"));
        posts[1] = _post(2, 0, keccak256("z2"));
        vm.prank(submitter);
        (uint64[] memory ids,) = batchhard.postBatch{value: 0}(posts, hex"", address(v), FEE_CAP);
        assertEq(ids.length, 2);
        assertEq(board.nextId(), 3);
    }


    // ---- 2. blob posts --------------------------------------------------------------------

    /// A blob post: `postBatchBlob` checks each post's `blobVersionedHash` against the blob, then
    /// posts through the same verify → submit → forward path.
    function test_postBatchBlob_checksVersionedHashAndLands() public {
        bytes memory blob = hex"0102030405060708090a0b0c0d0e0f10";
        bytes32 vh = sha256(blob);
        vh = (vh & 0x00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) | bytes32(uint256(0x01) << 248);

        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256(blob));
        posts[0].blobVersionedHash = vh;

        bytes[] memory blobs = new bytes[](1);
        blobs[0] = blob;

        vm.prank(submitter);
        (uint64[] memory ids,) = batchhard.postBatchBlob{value: 0}(blobs, posts, hex"", address(0), FEE_CAP);
        assertEq(ids.length, 1);
        assertEq(board.nextId(), 2);
    }

    /// A blob post whose versioned hash does not match the blob reverts (nothing lands).
    function test_postBatchBlob_rejectsWrongVersionedHash() public {
        bytes memory blob = hex"0102030405060708090a0b0c0d0e0f10";
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256(blob));
        posts[0].blobVersionedHash = keccak256(blob); // wrong: keccak instead of the versioned hash

        bytes[] memory blobs = new bytes[](1);
        blobs[0] = blob;

        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatchBlob{value: 0}(blobs, posts, hex"", address(0), FEE_CAP);
        assertEq(board.nextId(), 1, "no post landed");
    }

    function test_postBatchBlob_lengthMismatchReverts() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256("x"));
        bytes[] memory blobs = new bytes[](0);
        vm.prank(submitter);
        vm.expectRevert();
        batchhard.postBatchBlob{value: 0}(blobs, posts, hex"", address(0), FEE_CAP);
    }

    /// A non-blob post (blobVersionedHash == 0) works through postBatchBlob with an empty blob.
    function test_postBatchBlob_allowsNonBlobPost() public {
        IBatchHard.Post[] memory posts = new IBatchHard.Post[](1);
        posts[0] = _post(1, 0, keccak256("x"));
        bytes[] memory blobs = new bytes[](1);
        blobs[0] = hex"";
        vm.prank(submitter);
        (uint64[] memory ids,) = batchhard.postBatchBlob{value: 0}(blobs, posts, hex"", address(0), FEE_CAP);
        assertEq(ids.length, 1);
    }

}
