#[starknet::interface]
pub trait IIssuerController<TContractState> {
    // Issuer details management
    // fn constructor(...)
    // fn set_owner(ref self: TContractState);

    // Schema definition management
    // fn constructor(...)

    // Revocation registry management
    fn update_registry(ref self: TContractState, revocation_registry_hash: felt252, revocation_registry_uri: felt252);
    fn get_registry(self: @TContractState) -> (felt252, felt252, u64);

    // Flow status management
    fn update_flow_status(ref self: TContractState, nonce: felt252, tag: felt252);

    // Debug getter
    // fn get_storage(self: @TContractState) -> (starknet::ContractAddress, felt252, felt252, felt252, ByteArray, ByteArray, ByteArray, felt252, felt252, u64);
}

mod IssuerEvents {
    #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
    pub struct IssuerCreated {
        #[key]
        pub owner: starknet::ContractAddress,
        #[key]
        pub issuer_id: felt252,
    }
}
mod RevocationRegistryEvents {
    #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
    pub struct RevocationRegistryUpdated { }
}
mod FlowEvents {
    #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
    pub struct FlowStatusUpdated {
        #[key]
        pub nonce: felt252,
        pub tag: felt252,
    }
}

mod ErrorMessages {
    pub const NOT_OWNER: felt252 = 'caller is not the owner';
}

#[starknet::contract]
mod IssuerController {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_tx_info, get_caller_address, get_block_timestamp};
    use super::{IssuerEvents::IssuerCreated, FlowEvents::FlowStatusUpdated, RevocationRegistryEvents::RevocationRegistryUpdated, ErrorMessages};

    #[storage]
    struct Storage {
        owner: ContractAddress,
        issuer_id: felt252,
        schema_hash: felt252, // Hash of serialized CredentialSchema
        schema_uri: felt252, // Resolves to serialized CredentialSchema
        verifying_key: ByteArray, // S::SecretKey
        revocation_verifying_key: ByteArray, // vb20:SecretKey
        verifiable_encryption_key: ByteArray, // PublicKey<Bls12381G2Impl>
        revocation_registry_hash: felt252, // Hash of full off-chain revocation registry data
        revocation_registry_uri: felt252, // Resolves to revocation registry
        revocation_registry_last_updated: u64, // Timestamp for last update of revocation registry
    }

    #[event]
    #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
    pub enum Event {
        IssuerCreated: IssuerCreated,
        RevocationRegistryUpdated: RevocationRegistryUpdated,
        FlowStatusUpdated: FlowStatusUpdated,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        issuer_id: felt252,
        schema_hash: felt252,
        schema_uri: felt252,
        verifying_key: ByteArray,
        revocation_verifying_key: ByteArray,
        verifiable_encryption_key: ByteArray,
        revocation_registry_hash: felt252,
        revocation_registry_uri: felt252,
    ) {
        self.owner.write(get_tx_info().unbox().account_contract_address);
        // self.owner.write(get_caller_address());
        self.issuer_id.write(issuer_id);
        self.schema_hash.write(schema_hash);
        self.schema_uri.write(schema_uri);
        self.verifying_key.write(verifying_key);
        self.revocation_verifying_key.write(revocation_verifying_key);
        self.verifiable_encryption_key.write(verifiable_encryption_key);
        self.revocation_registry_hash.write(revocation_registry_hash);
        self.revocation_registry_uri.write(revocation_registry_uri);
        self.revocation_registry_last_updated.write(get_block_timestamp());

        self.emit(Event::IssuerCreated(IssuerCreated { owner: self.owner.read(), issuer_id }));
    }

    #[abi(embed_v0)]
    impl IssuerController of super::IIssuerController<ContractState> {
        // fn set_owner(
        //     ref self: ContractState
        // ) {
        //     self.owner.write(get_caller_address());
        // }

        fn update_registry(
            ref self: ContractState,
            revocation_registry_hash: felt252,
            revocation_registry_uri: felt252
        ) {
            assert(get_caller_address() == self.owner.read(), ErrorMessages::NOT_OWNER);
            self.revocation_registry_hash.write(revocation_registry_hash);
            self.revocation_registry_uri.write(revocation_registry_uri);
            self.revocation_registry_last_updated.write(get_block_timestamp());
            self.emit(Event::RevocationRegistryUpdated(RevocationRegistryUpdated { }));
        }

        fn get_registry(
            self: @ContractState
        ) -> (felt252, felt252, u64) {
            (self.revocation_registry_hash.read(),
            self.revocation_registry_uri.read(),
            self.revocation_registry_last_updated.read())
        }

        fn update_flow_status(
            ref self: ContractState,
            nonce: felt252,
            tag: felt252
        ) {
            assert(get_caller_address() == self.owner.read(), ErrorMessages::NOT_OWNER);
            self.emit(Event::FlowStatusUpdated(FlowStatusUpdated { nonce, tag }));
        }

        // fn get_storage(
        //     self: @ContractState,
        // ) -> (ContractAddress, felt252, felt252, felt252, ByteArray, ByteArray, ByteArray, felt252, felt252, u64) {
        //     (self.owner.read(),
        //     self.issuer_id.read(),
        //     self.schema_hash.read(),
        //     self.schema_uri.read(),
        //     self.verifying_key.read(),
        //     self.revocation_verifying_key.read(),
        //     self.verifiable_encryption_key.read(),
        //     self.revocation_registry_hash.read(),
        //     self.revocation_registry_uri.read(),
        //     self.revocation_registry_last_updated.read())
        // }
    }
}

// // // Test Suite for IssuerController Contract

// // // Setup: Deploy the contract once for all tests, or redeploy for each test if state isolation is critical.
// // // Assume a testing framework that allows mocking `get_caller_address()` and `get_block_info()`.

// // // --- Test Constructor ---
// // test_constructor_initializes_state_and_emits_event():
// //     // Mock caller address and block timestamp
// //     mock_caller_address = 0x123
// //     mock_block_timestamp = 1000

// //     // Call constructor with sample data
// //     (
// //         issuer_id: 1,
// //         schema_hash: 2,
// //         schema_uri: 3,
// //         verifying_key: "vk1",
// //         revocation_verifying_key: "rvk1",
// //         verifiable_encryption_key: "vek1",
// //         revocation_registry_hash: 4,
// //         revocation_registry_uri: 5
// //     )
// //     o
// //     // Assertions for storage variables
// //     assert_eq(contract.owner.read(), mock_caller_address)
// //     assert_eq(contract.issuer_id.read(), 1)
// //     assert_eq(contract.schema_hash.read(), 2)
// //     assert_eq(contract.schema_uri.read(), 3)
// //     assert_eq(contract.verifying_key.read(), "vk1")
// //     assert_eq(contract.revocation_verifying_key.read(), "rvk1")
// //     assert_eq(contract.verifiable_encryption_key.read(), "vek1")
// //     assert_eq(contract.revocation_registry_hash.read(), 4)
// //     assert_eq(contract.revocation_registry_uri.read(), 5)
// //     assert_eq(contract.revocation_registry_last_updated.read(), mock_block_timestamp)

// //     // Assertions for emitted event
// //     assert_event_emitted(IssuerCreated, {owner: mock_caller_address, issuer_id: 1})


// // // --- Test update_registry ---
// // test_update_registry_by_owner_updates_state_and_emits_event():
// //     // Setup: Deploy contract, set owner
// //     // Mock caller address as owner
// //     mock_caller_address = contract_owner_address
// //     mock_block_timestamp = 2000

// //     // Call update_registry
// //     update_registry(new_hash: 10, new_uri: 11)

// //     // Assertions for storage variables
// //     assert_eq(contract.revocation_registry_hash.read(), 10)
// //     assert_eq(contract.revocation_registry_uri.read(), 11)
// //     assert_eq(contract.revocation_registry_last_updated.read(), mock_block_timestamp)

// //     // Assertions for emitted event
// //     assert_event_emitted(RevocationRegistryUpdated, {})

// // test_update_registry_by_non_owner_reverts_with_error():
// //     // Setup: Deploy contract, set owner
// //     // Mock caller address as non-owner
// //     mock_caller_address = non_owner_address

// //     // Expect revert with specific error message
// //     expect_revert(ErrorMessages::NOT_OWNER)
// //     update_registry(new_hash: 10, new_uri: 11)


// // // --- Test get_registry ---
// // test_get_registry_returns_correct_values():
// //     // Setup: Deploy contract, set registry values
// //     contract.revocation_registry_hash.write(100)
// //     contract.revocation_registry_uri.write(200)
// //     contract.revocation_registry_last_updated.write(3000)

// //     // Call get_registry
// //     (hash, uri, timestamp) = get_registry()

// //     // Assertions for returned values
// //     assert_eq(hash, 100)
// //     assert_eq(uri, 200)
// //     assert_eq(timestamp, 3000)


// // // --- Test update_flow_status ---
// // test_update_flow_status_by_owner_emits_event():
// //     // Setup: Deploy contract, set owner
// //     // Mock caller address as owner
// //     mock_caller_address = contract_owner_address

// //     // Call update_flow_status
// //     update_flow_status(nonce: 50, tag: 60)

// //     // Assertions for emitted event
// //     assert_event_emitted(FlowStatusUpdated, {nonce: 50, tag: 60})

// // test_update_flow_status_by_non_owner_reverts_with_error():
// //     // Setup: Deploy contract, set owner
// //     // Mock caller address as non-owner
// //     mock_caller_address = non_owner_address

// //     // Expect revert with specific error message
// //     expect_revert(ErrorMessages::NOT_OWNER)
// //     update_flow_status(nonce: 50, tag: 60)





// #[starknet::interface]
// pub trait IInventoryContract<TContractState> {
//     fn get_inventory_count(self: @TContractState) -> u32;
//     fn get_max_capacity(self: @TContractState) -> u32;
//     fn get_addresses(self: @TContractState) -> (starknet::ContractAddress, starknet::ContractAddress, starknet::ContractAddress);
//     fn update_inventory(ref self: TContractState, new_count: u32);
// }

// /// An external function that encodes constraints for update inventory
// fn check_update_inventory(new_count: u32, max_capacity: u32) -> Result<u32, felt252> {
//     if new_count == 0 {
//         return Result::Err('OutOfStock');
//     }
//     if new_count > max_capacity {
//         return Result::Err('ExceedsCapacity');
//     }

//     Result::Ok(new_count)
// }

// #[starknet::contract]
// pub mod InventoryContract {
//     use super::check_update_inventory;
//     use starknet::{get_caller_address, ContractAddress};
//     use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

//     #[storage]
//     pub struct Storage {
//         pub inventory_count: u32,
//         pub max_capacity: u32,
//         pub owner: ContractAddress,
//     }

//     #[event]
//     #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
//     pub enum Event {
//         InventoryUpdated: InventoryUpdated,
//     }

//     #[derive(Copy, Drop, Debug, PartialEq, starknet::Event)]
//     pub struct InventoryUpdated {
//         pub new_count: u32,
//     }

//     #[constructor]
//     pub fn constructor(ref self: ContractState, max_capacity: u32) {
//         self.inventory_count.write(0);
//         self.max_capacity.write(max_capacity);
//         self.owner.write(get_caller_address());
//     }

//     #[abi(embed_v0)]
//     pub impl InventoryContractImpl of super::IInventoryContract<ContractState> {
//         fn get_inventory_count(self: @ContractState) -> u32 {
//             self.inventory_count.read()
//         }

//         fn get_max_capacity(self: @ContractState) -> u32 {
//             self.max_capacity.read()
//         }

//         fn get_addresses(self: @ContractState) -> (ContractAddress, ContractAddress, ContractAddress) {
//             let tx_info = starknet::get_tx_info().unbox();
//             let account_contract_address = tx_info.account_contract_address;
//             let caller_address = get_caller_address();
//             (account_contract_address, caller_address, get_caller_address())
//         }

//         fn update_inventory(ref self: ContractState, new_count: u32) {
//             let tx_info = starknet::get_tx_info().unbox();
//             let account_contract_address = tx_info.account_contract_address;
//             assert(self.owner.read() == account_contract_address, 'Not owner');

//             match check_update_inventory(new_count, self.max_capacity.read()) {
//                 Result::Ok(new_count) => self.inventory_count.write(new_count),
//                 Result::Err(error) => { panic!("{}", error); },
//             }

//             self.emit(Event::InventoryUpdated(InventoryUpdated { new_count }));
//         }
//     }
// }