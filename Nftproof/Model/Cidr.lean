import Nftproof.Model.Types
namespace Nftproof
def Cidr.mask (c : Cidr) : BitVec 32 :=
  (BitVec.allOnes 32) <<< (32 - c.len.val)
def Cidr.network (c : Cidr) : BitVec 32 := c.addr &&& c.mask
def Cidr.contains (c : Cidr) (a : BitVec 32) : Bool :=
  (a &&& c.mask) == c.network
end Nftproof
