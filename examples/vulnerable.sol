// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Local fixture for the GenBounty scanner. It is not a production vault.
contract GenBountyVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
    }

    function adminSweep(address payable to) external {
        require(tx.origin == owner, "not owner");
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok, "sweep failed");
    }
}
