// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script} from "forge-std/Script.sol";
import {CredentialRegistry} from "../src/CredentialRegistry.sol";

/**
 * @notice Deploys CredentialRegistry and grants the configured issuer role.
 * @dev The account used by `forge script --broadcast` must be ADMIN_ADDRESS,
 *      because it is the administrator that grants ISSUER_ROLE.
 */
contract Deploy is Script {
    function run() external returns (CredentialRegistry registry) {
        address admin = vm.envAddress("ADMIN_ADDRESS");
        address issuer = vm.envAddress("ISSUER_ADDRESS");

        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address signer = vm.addr(deployerPrivateKey);
        require(signer == admin, "PRIVATE_KEY must belong to ADMIN_ADDRESS");

        vm.startBroadcast(deployerPrivateKey);

        registry = new CredentialRegistry(admin);
        registry.grantRole(registry.ISSUER_ROLE(), issuer);

        vm.stopBroadcast();

        console2.log("CredentialRegistry deployed at:", address(registry));
        console2.log("Admin:", admin);
        console2.log("Issuer:", issuer);
    }
}
