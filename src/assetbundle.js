const crypto = require('crypto');

// credit
//https://github.com/zhangjiequan/AssetStudio/blob/c32bde552015a6cd56ace1c7b60d586084fc3876/AssetStudio/BundleFile.cs

const CompressType = {
    None: 0,
    Lzma: 1,
    Lz4: 2,
    Lz4HC: 3,
    Lzham: 4
};



function parseHeader(buffer) {
    if (buffer.length < 0x40) {
        console.log('Buffer length mismatch');
        return false;
    }

    // 0x00 - 0x08: char signature[8]
    const signature = buffer.slice(0x00, 0x08).toString('utf8').replace(/\0.*$/g, '');

    // 0x08 - 0x0C: uint32 version (BE)
    const version = buffer.readUInt32BE(0x08);

    if(version < 8)
    {
        console.log("Version mismatch");
        return false;
    }

    // 0x0C - 0x22: char unityRevision[22]
    const unityRevision = buffer.slice(0x0C, 0x22).toString('utf8').replace(/\0.*$/g, '');

    // 0x22 - 0x2A: uint64 size (BE)
    const size = buffer.readBigUInt64BE(0x22);

    // 0x2A - 0x2E: uint32 compressedBlocksInfoSize (BE)
    const compressedBlocksInfoSize = buffer.readUInt32BE(0x2A);

    // 0x2E - 0x32: uint32 uncompressedBlocksInfoSize (BE)
    const uncompressedBlocksInfoSize = buffer.readUInt32BE(0x2E);

    // 0x32 - 0x36: uint32 flags (BE)
    const flags = buffer.readUInt32BE(0x32);

    // BlocksInfoAtTheEnd
    if((flags & 0x80) === 0)
    {
        console.log("blocks not at the end");
        return false;
    }

    return {
        signature,
        version,
        unityRevision,
        size,
        compressedBlocksInfoSize,
        uncompressedBlocksInfoSize,
        flags,
    };
}

class StorageBlock
{
    uncompressedSize; // uint
    compressedSize; // uint
    flags; // uint16
}
var BlocksInfo = [];

class Node 
{
    offset; //bigint
    size; // bigint
    flags; // uint
    path; // string
}
var DirectoryInfo = [];

function parseBlocksInfo(buffer)
{
    let uncompressedDataHash = buffer.subarray(0, 16);
    let blocksInfoCount = buffer.readUInt32BE(16);
    console.log(blocksInfoCount);
    let offset = 20;

    for(let i = 0; i < blocksInfoCount; ++i)
    {
        BlocksInfo[i] = new StorageBlock();
        BlocksInfo[i].uncompressedSize = buffer.readUInt32BE(offset);
        BlocksInfo[i].compressedSize = buffer.readUInt32BE(offset + 4);
        
        //console.log(`compressedSize: ${BlocksInfo[i].compressedSize.toString(16)} uncompressedSize: ${BlocksInfo[i].uncompressedSize.toString(16)}`);
        
        // decrease encrypted block length
        let delta = 0x20
        if(BlocksInfo[i].compressedSize > 0xFFFF)
        {
            delta = 0x40;
        }
        buffer.writeUInt32BE(BlocksInfo[i].compressedSize - delta, offset + 4);
        
        BlocksInfo[i].flags = buffer.readUint16BE(offset + 8);
        offset += 10;
    }

    let nodesCount = buffer.readInt32BE(offset);
    offset += 4;
    for(let i = 0; i < nodesCount; ++i)
    {
        DirectoryInfo[i] = new Node();
        DirectoryInfo[i].offset = buffer.readBigInt64BE(offset);
        offset +=8;

        DirectoryInfo[i].size = buffer.readBigInt64BE(offset);
        offset += 8;

        DirectoryInfo[i].flags = buffer.readUInt32BE(offset);
        offset += 4;
        
        let path = Buffer.from([]);
        let c = buffer.subarray(offset, offset+1);
        offset++;
        while(c[0] != 0)
        {
            path = Buffer.concat([path, c]);
            c = buffer.subarray(offset, offset+1);
            offset++;
        }

        DirectoryInfo[i].path = path.toString();
        //console.log(path.toString());
    }

    return buffer;
}

function decryptBlocks(buffer, key) {
    const blocks = [];
    let offset = 0;
    while (offset < buffer.length) {
        if (offset + 12 + 4 > buffer.length) {
            blocks.push(buffer.subarray(offset));
            break;
        }

        const iv = buffer.subarray(offset, offset + 12);
        const length = buffer.readUInt32LE(offset + 12);

        const ciphertextStart = offset + 16;
        const ciphertextEnd = ciphertextStart + length;
        const tagStart = ciphertextEnd;
        const tagEnd = tagStart + 16;

        if (tagEnd > buffer.length) {
            blocks.push(buffer.subarray(offset));
            break;
        }

        const ciphertext = buffer.subarray(ciphertextStart, ciphertextEnd);
        const authTag = buffer.subarray(tagStart, tagEnd);

        const decipher = crypto.createDecipheriv(`aes-256-gcm`, key, iv);
        decipher.setAuthTag(authTag);
        try {
            const decrypted = Buffer.concat([
                decipher.update(ciphertext),
                decipher.final()
            ]);
            blocks.push(decrypted);
            offset = tagEnd;
        }
        catch(e)
        {
            console.log(`Error at: block ${blocks.length + 1}, offset ${offset.toString(16)}`, e);
            return false;
        }

    }
    return blocks;
}

function decrypt(buffer, key)
{
    if(key.length != 32)
        return false;

    const header = parseHeader(buffer);
    if(!header)
        return false;

    console.log(header);
    
    if(header.signature != "UnityFS")
        return false;

    if(header.version != 8)
        return false;

    if((header.flags & 0x400) === 0) // 0x400 - unitycn encrypt flag
    {
        console.log("not encrypted");
        return false;
    }

    const blockInfoStartFileOffset = buffer.length - header.compressedBlocksInfoSize;
    const blockInfo = buffer.subarray(blockInfoStartFileOffset);
    
    switch(header.flags & 0x3f) // CompressionTypeMask
    {
        case CompressType.None: 
        {
            
        }
        break;
        case CompressType.Lz4:
        {

        }
        break;
        case CompressType.Lzma:
        {

        }
        break;
        case CompressType.Lz4HC:
        {

        }
        break;
        case CompressType.Lzham:
        {
            
        }
        break;
    }

    const fixedBlockInfoBuffer = parseBlocksInfo(blockInfo);
    if(!fixedBlockInfoBuffer)
    {
        console.log("blockInfo parse failed");
        return false;
    }

    console.log(header);

    const blocks = decryptBlocks(buffer.subarray(0x40, blockInfoStartFileOffset), key);
    if(!blocks)
    {
        console.log("found invalid blocks or other error");
        return false;
    }

    let totalBundleLength = 0x40;
    for(const b of blocks)
    {
        totalBundleLength += b.length;
    }
    totalBundleLength += fixedBlockInfoBuffer.length;

    const newBaseHeader = buffer.subarray(0, 0x40);
    newBaseHeader.writeUInt32BE(header.flags & ~0x400, 0x32); // remove encrypted flag
    newBaseHeader.writeBigUInt64BE(BigInt(totalBundleLength), 0x22);
    
    return Buffer.concat([
        newBaseHeader,
        ...blocks,
        fixedBlockInfoBuffer
    ]);
}

module.exports = decrypt;