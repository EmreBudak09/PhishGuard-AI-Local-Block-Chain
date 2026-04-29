// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract PhishingRegistry {
    struct Record {
        string url;
        string reason;
        uint256 timestamp;
        address reportedBy;
    }

    mapping(bytes32 => Record) public records;
    bytes32[] public allRecordHashes;

    event NewPhishingReported(string url, address reportedBy);

    // Bir URL'yi zincire kaydetme fonksiyonu
    function reportPhishing(string memory _url, string memory _reason) public {
        bytes32 urlHash = keccak256(abi.encodePacked(_url));
        
        // Eğer zaten kayıtlıysa üstüne yazma (opsiyonel)
        records[urlHash] = Record({
            url: _url,
            reason: _reason,
            timestamp: block.timestamp,
            reportedBy: msg.sender
        });

        allRecordHashes.push(urlHash);
        emit NewPhishingReported(_url, msg.sender);
    }

    // Toplam kayıt sayısını alma
    function getRecordCount() public view returns (uint256) {
        return allRecordHashes.length;
    }
}