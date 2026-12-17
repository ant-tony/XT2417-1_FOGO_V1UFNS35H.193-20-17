What is this?
A boot image and the extracted kernel

What will it be?
Hopefully a Jailbreak root for this firmware version.

How did we get here?
Saw someone on reddit talking about a jailbreak, saw CVE-2026-99491, then in another post, then another. Thought hey, let's see if this is present on my own device.
Started pulling the thread. Adb, looks good. Cool, maybe there's something. So I found a FW DL, and got to work. After ripping the kernel, I used kernelkatana 
to re symbolize and confirmed the patch was in fact not back ported. Next, we must use disassembly to find the memory access patterns of the target structure, 
where "base address + fixed immediate" corresponds to field offsets. IDK. I don't know what I'm doing. Will update (probably).
