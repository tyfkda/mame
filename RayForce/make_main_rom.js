#!/usr/bin/env node

import fs from 'fs/promises'
import util from 'util'
import {unzip} from 'fflate'

const kRomFilePath = '../roms/rayforcej.zip'

const kRomFiles = [
    'd66-18.ic24',
    'd66-19.ic26',
    'd66-21.ic37',
    'd66-20.ic35',
]

async function main() {
    const buffer = await fs.readFile(kRomFilePath)
    const options = {
        filter: (file) => kRomFiles.includes(file.name),
    }
    const loadedZip = await util.promisify(unzip)(buffer, options)

    const n = kRomFiles.length
    const interleaved = new Uint8Array(0x40000 * n)
    for (let i = 0; i < n; ++i) {
        const romFile = kRomFiles[i]
        const romData = loadedZip[romFile]
        for (let j = 0; j < romData.length; ++j) {
            interleaved[j * n + i] = romData[j]
        }
    }
    await fs.writeFile('./rayforce_main_rom.bin', interleaved)
}

main()
