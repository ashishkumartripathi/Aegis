import SmoothScroll from "./components/motion/SmoothScroll";
import CustomCursor from "./components/motion/CustomCursor";
import TelemetryNav from "./components/sections/TelemetryNav";
import HeroSection from "./components/sections/HeroSection";
import AppShowcase from "./components/sections/AppShowcase";
import VideoAndSim from "./components/sections/VideoAndSim";
import PinnedStory from "./components/sections/PinnedStory";
import CreatorSuite from "./components/sections/CreatorSuite";
import McpCliHub from "./components/sections/McpCliHub";
import DownloadMatrix from "./components/sections/DownloadMatrix";
import Footer from "./components/sections/Footer";
import { ThemeProvider } from "./theme/ThemeProvider";

export default function App() {
  return (
    <ThemeProvider>
      <div id="top" className="relative min-h-screen bg-obsidian text-chalk">
        <SmoothScroll />
        <CustomCursor />
        <TelemetryNav />

        <main>
          <HeroSection />
          <AppShowcase />
          <VideoAndSim />
          <PinnedStory />
          <CreatorSuite />
          <McpCliHub />
          <DownloadMatrix />
        </main>

        <Footer />
      </div>
    </ThemeProvider>
  );
}
