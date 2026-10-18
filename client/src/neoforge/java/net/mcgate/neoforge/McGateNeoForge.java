package net.mcgate.neoforge;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.api.distmarker.Dist;
import net.mcgate.client.ClientBridge;
@Mod(value="mcgate",dist=Dist.CLIENT)
public final class McGateNeoForge {
    public McGateNeoForge(){ClientBridge.init(FMLPaths.CONFIGDIR.get());}
}
