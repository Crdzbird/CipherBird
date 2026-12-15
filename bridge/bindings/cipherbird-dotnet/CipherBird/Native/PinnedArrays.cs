using System.Runtime.InteropServices;

namespace CipherBirdNet.Native;

/// <summary>
/// A list of byte arrays pinned for one call that takes parallel
/// pointer and length arrays (const uint8_t* const*, const size_t*).
/// </summary>
internal sealed unsafe class PinnedArrays : IDisposable
{
    private readonly GCHandle[] _handles;

    internal PinnedArrays(IReadOnlyList<byte[]> arrays, string name)
    {
        ArgumentNullException.ThrowIfNull(arrays, name);
        for (var i = 0; i < arrays.Count; i++)
            if (arrays[i] is null) throw new ArgumentException($"cipherbird: {name}[{i}] is null", name);
        _handles = new GCHandle[arrays.Count];
        Pointers = new IntPtr[arrays.Count];
        Lengths = new nuint[arrays.Count];
        for (var i = 0; i < arrays.Count; i++)
        {
            var array = arrays[i];
            _handles[i] = GCHandle.Alloc(array, GCHandleType.Pinned);
            Pointers[i] = array.Length == 0 ? IntPtr.Zero : _handles[i].AddrOfPinnedObject();
            Lengths[i] = (nuint)array.Length;
        }
    }

    internal IntPtr[] Pointers { get; }

    internal nuint[] Lengths { get; }

    internal int Count => Pointers.Length;

    public void Dispose()
    {
        foreach (var handle in _handles)
            if (handle.IsAllocated) handle.Free();
    }
}
