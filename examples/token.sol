// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Local token fixture. Heuristics only — not a verdict.
contract GenBountyToken {
    string public name = "GenBounty Token";
    mapping(address => uint256) public balanceOf;
    mapping(address => bool) public blacklist;
    uint256 public totalSupply;
    uint256 public buyFee = 12;
    bool public tradingOpen;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(!blacklist[msg.sender], "blocked");
        require(tradingOpen, "closed");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function renounceOwnership() external {
        require(msg.sender == owner, "not owner");
        owner = address(0);
    }
}
