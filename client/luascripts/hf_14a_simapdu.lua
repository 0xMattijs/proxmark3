local getopt = require('getopt')
local ansicolors = require('ansicolors')
local sim = require('sim14a_apdu')

copyright = ''
author = 'Iceman'
version = 'v1.1.0'
desc = [[
Simulates an ISO/IEC 14443-4 type A tag whose APDUs are answered by this script.
The device forwards each I-block's APDU, the script sends the answer back.
This example answers SELECT with 9000 and anything else with 6D00, put your own
logic in `answer()`. A long answer is sent in chained blocks by the lualib.
The receive loop lives in the sim14a_apdu library.
Press <Enter> or the pm3 button to stop.
]]
example = [[
    script run hf_14a_simapdu
    script run hf_14a_simapdu -u 11223344556677
    script run hf_14a_simapdu -t 11 -u 11223344
]]
usage = [[
script run hf_14a_simapdu [-h] [-t <type>] [-u <hex>]
]]
arguments = [[
    -h             this help
    -t <type>      hf 14a sim tag type that answers RATS, not 1 or 2 (default 4, ISO/IEC 14443-4)
    -u <hex>       4, 7 or 10 byte UID (default 11223344)
]]

local function help()
    print(copyright)
    print(author)
    print(version)
    print(desc)
    print(ansicolors.cyan..'Usage'..ansicolors.reset)
    print(usage)
    print(ansicolors.cyan..'Arguments'..ansicolors.reset)
    print(arguments)
    print(ansicolors.cyan..'Example usage'..ansicolors.reset)
    print(example)
end

-- APDU in, answer out, both hex strings
local function answer(apdu)
    if apdu:sub(1, 4) == '00A4' then
        return '9000'
    end
    return '6D00'
end

local function main(args)

    local tagtype = 4
    local uid = '11223344'
    for o, a in getopt.getopt(args, 'ht:u:') do
        if o == 'h' then return help() end
        if o == 't' then tagtype = tonumber(a) end
        if o == 'u' then uid = a end
    end

    local status, err = sim.run{ uid = uid, tagtype = tagtype, answer = answer, trace = true }
    if err then
        print(err)
    elseif status == nil then
        print('Simulation stopped')
    else
        print(string.format('Simulation ended, status %d', status))
    end
end

main(args)
