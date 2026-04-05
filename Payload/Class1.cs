using System;

namespace Payload
{
    public class Class1
    {
        public void LoadPayload()
        {
            Console.WriteLine("[*] Payload.LoadPayload executed!");
        }

        public void VirtualAlloc()
        {
            Console.WriteLine("[*] Payload.VirtualAlloc (fake) called!");
        }
    }
}
