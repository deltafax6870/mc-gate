package net.mcgate.fabric;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.loader.api.FabricLoader;
import net.mcgate.client.ClientBridge;
public final class McGateFabric implements ClientModInitializer {
    public void onInitializeClient(){ClientBridge.init(FabricLoader.getInstance().getConfigDir());}
}
