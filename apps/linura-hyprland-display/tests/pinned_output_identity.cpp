// Exercise actual pinned Aquamarine metadata, including in-place updates of
// one unchanged output object. No native output, service or effect is created.
#include "native_output_identity.h"
#include "pinned_modeset_buffer.h"
#include "pinned_startup_output.h"

#include <aquamarine/backend/Backend.hpp>
#include <aquamarine/buffer/Buffer.hpp>
#include <gtest/gtest.h>
#include <limits>

using namespace Linura::HyprlandDisplay;

namespace {
class Output final : public Aquamarine::IOutput
{
  public:
    bool commit() override
    {
        ADD_FAILURE() << "identity observation attempted a write";
        return false;
    }
    bool test() override
    {
        ADD_FAILURE() << "identity observation attempted a native test";
        return false;
    }
    Hyprutils::Memory::CSharedPointer<Aquamarine::IBackendImplementation> getBackend() override
    {
        return nullptr;
    }
    std::vector<Aquamarine::SDRMFormat> getRenderFormats() override
    {
        ADD_FAILURE() << "identity observation performed an additional native query";
        return {};
    }
    bool pendingPageFlip() override
    {
        return false;
    }
    bool pendingIdleFrame() override
    {
        return false;
    }
};

class Buffer final : public Aquamarine::IBuffer
{
  public:
    std::uint32_t format = DRM_FORMAT_INVALID;
    Aquamarine::SDMABUFAttrs dmabuf() override
    {
        return {.success = true, .size = size, .format = format};
    }
    Aquamarine::eBufferCapability caps() override
    {
        return Aquamarine::BUFFER_CAPABILITY_NONE;
    }
    Aquamarine::eBufferType type() override
    {
        return Aquamarine::BUFFER_TYPE_MISC;
    }
    void update(const Hyprutils::Math::CRegion &) override {}
    bool isSynchronous() override
    {
        return true;
    }
    bool good() override
    {
        return true;
    }
};

class ModesetAllocator final : public Aquamarine::IAllocator
{
  public:
    explicit ModesetAllocator(Hyprutils::Memory::CSharedPointer<Aquamarine::CBackend> backend)
        : backend_(std::move(backend))
    {}
    Hyprutils::Memory::CSharedPointer<Aquamarine::IBuffer>
    acquire(const Aquamarine::SAllocatorBufferParams &params,
            Hyprutils::Memory::CSharedPointer<Aquamarine::CSwapchain>) override
    {
        auto buffer = Hyprutils::Memory::makeShared<Buffer>();
        buffer->size = params.size;
        buffer->format = params.format;
        return buffer;
    }
    Hyprutils::Memory::CSharedPointer<Aquamarine::CBackend> getBackend() override
    {
        return backend_;
    }
    int drmFD() override
    {
        return -1;
    }
    Aquamarine::eAllocatorType type() override
    {
        return Aquamarine::AQ_ALLOCATOR_TYPE_DRM_DUMB;
    }

  private:
    Hyprutils::Memory::CSharedPointer<Aquamarine::CBackend> backend_;
};

TEST(LinuraProtectedModeset, ReplacesStaleSameFormatBufferAndSkipsUnavailableScanout)
{
    using Hyprutils::Memory::makeShared;
    Aquamarine::SBackendImplementationOptions implementation;
    implementation.backendType = Aquamarine::AQ_BACKEND_NULL;
    const auto backend =
        Aquamarine::CBackend::create({implementation}, Aquamarine::SBackendOptions{});
    ASSERT_TRUE(backend);
    Output output;
    output.swapchain = Aquamarine::CSwapchain::create(makeShared<ModesetAllocator>(backend),
                                                      backend->getImplementations().at(0));
    auto options = Aquamarine::SSwapchainOptions{};
    options.length = 3;
    options.scanout = true;
    options.format = DRM_FORMAT_XRGB8888;
    options.size = {1920, 1080};
    ASSERT_TRUE(output.swapchain->reconfigure(options));
    const auto retired = output.swapchain->next(nullptr);
    output.state->setBuffer(retired);
    output.state->setEnabled(true);
    output.state->setFormat(options.format);

    options.size = {1280, 720};
    const auto requested = makeShared<Aquamarine::SOutputMode>();
    requested->pixelSize = options.size;
    output.state->setMode(requested);
    EXPECT_FALSE(stageOwnedModesetBuffer(output)); // Still the old chain.
    ASSERT_TRUE(output.swapchain->reconfigure(options));
    ASSERT_EQ(output.state->state().buffer, retired); // Pinned upstream behavior.
    ASSERT_EQ(retired->dmabuf().format, options.format);
    ASSERT_NE(retired->size, options.size);
    ASSERT_FALSE(output.swapchain->contains(retired));

    const auto pinned = output.swapchain->next(nullptr);
    const auto leased = output.swapchain->next(nullptr);
    const auto available = output.swapchain->next(nullptr);
    pinned->backendPin();
    leased->lock();
    ASSERT_TRUE(stageOwnedModesetBuffer(output));
    EXPECT_EQ(output.state->state().buffer, available);
    EXPECT_EQ(output.swapchain->next(nullptr), pinned); // Render cursor unchanged.
    output.swapchain->rollback();
    EXPECT_TRUE(stageOwnedModesetBuffer(output)); // Commit can repeat test's staging.

    available->backendPin();
    EXPECT_FALSE(stageOwnedModesetBuffer(output));
    EXPECT_EQ(output.state->state().buffer, available); // Failure cannot substitute a busy buffer.
    int age = -1;
    EXPECT_FALSE(acquireProtectedRenderBuffer(output, age));
    available->backendUnpin();
    EXPECT_EQ(acquireProtectedRenderBuffer(output, age), available);
    EXPECT_EQ(age, 0);
    // The test/commit cursor is preserved. The renderer must still skip the
    // next slot if that slot has just become the modeset scanout.
    available->backendPin();
    pinned->backendUnpin();
    leased->unlock();
    EXPECT_EQ(acquireProtectedRenderBuffer(output, age), pinned);
    EXPECT_EQ(acquireProtectedRenderBuffer(output, age), leased);
    EXPECT_EQ(acquireProtectedRenderBuffer(output, age), pinned);
    EXPECT_EQ(age, 0);
    available->backendUnpin();
}

TEST(LinuraProtectedModeset, DisableAcceptsOnlyTheExactNativeProperties)
{
    Output output;
    EXPECT_FALSE(stagedProtectedDisable(output, false));
    output.state->setEnabled(false);
    EXPECT_TRUE(stagedProtectedDisable(output, true));
    EXPECT_TRUE(stagedProtectedDisable(output, false));
    output.state->setAdaptiveSync(true);
    EXPECT_FALSE(stagedProtectedDisable(output, false));
    output.state->setAdaptiveSync(false);
    EXPECT_TRUE(stagedProtectedDisable(output, false));
    EXPECT_FALSE(stagedProtectedDisable(output, true));
    output.state->setEnabled(true);
    EXPECT_FALSE(stagedProtectedDisable(output, false));
    output.state->setEnabled(false);
    output.state->setGammaLut({100, 100, 100});
    EXPECT_FALSE(stagedProtectedDisable(output, false));
}

void initialize(Output &output)
{
    output.name = "DP-1";
    output.description = "Fixture panel";
    output.make = "Fixture";
    output.model = "Panel";
    output.serial = "serial-one";
    output.physicalSize = {600, 340};
    output.parsedEDID.make = "EDID fixture";
    output.parsedEDID.model = "EDID panel";
    output.parsedEDID.serial = "EDID serial-one";
}

TEST(LinuraStartupOutput, OnlyTheSelectedNativeBaselineCanBootstrapOpaqueScanout)
{
    Output output;
    const auto selected = Hyprutils::Memory::makeShared<Aquamarine::SOutputMode>();
    const auto other = Hyprutils::Memory::makeShared<Aquamarine::SOutputMode>();
    output.modes = {selected};
    output.state->setEnabled(true);
    output.state->setMode(selected);
    output.state->setFormat(DRM_FORMAT_XRGB8888);
    EXPECT_FALSE(initialOpaqueModeset(output, selected.get(), DRM_FORMAT_XRGB8888));
    output.state->setBuffer(Hyprutils::Memory::makeShared<Buffer>());
    EXPECT_TRUE(initialOpaqueModeset(output, selected.get(), DRM_FORMAT_XRGB8888));
    EXPECT_FALSE(initialOpaqueModeset(output, other.get(), DRM_FORMAT_XRGB8888));
    EXPECT_FALSE(initialOpaqueModeset(output, selected.get(), DRM_FORMAT_XBGR8888));
    output.modes = {other};
    EXPECT_FALSE(initialOpaqueModeset(output, selected.get(), DRM_FORMAT_XRGB8888));
    output.modes = {selected};
    output.state->setEnabled(false);
    EXPECT_FALSE(initialOpaqueModeset(output, selected.get(), DRM_FORMAT_XRGB8888));
    output.state->setEnabled(true);
    output.state->setGammaLut({100, 100, 100});
    EXPECT_FALSE(initialOpaqueModeset(output, selected.get(), DRM_FORMAT_XRGB8888));
}

TEST(LinuraDisplayPinnedIdentity, InPlaceConnectorAndEdidChangesInvalidateIdentity)
{
    Output output;
    initialize(output);
    const auto baseline = nativeOutputIdentity(output);
    ASSERT_TRUE(baseline);
    EXPECT_EQ(baseline, nativeOutputIdentity(output));
    for (auto *field :
         {&output.name, &output.description, &output.make, &output.model, &output.serial,
          &output.parsedEDID.make, &output.parsedEDID.model, &output.parsedEDID.serial}) {
        const auto saved = *field;
        *field += "-replacement";
        EXPECT_NE(baseline, nativeOutputIdentity(output));
        *field = saved;
    }
    output.physicalSize.x += 1;
    EXPECT_NE(baseline, nativeOutputIdentity(output));
    output.physicalSize.x -= 1;
    output.parsedEDID.supportsBT2020 = true;
    EXPECT_NE(baseline, nativeOutputIdentity(output));
}

TEST(LinuraDisplayPinnedIdentity, CapabilityChangesAreDistinctFromLayoutEffects)
{
    Output output;
    initialize(output);
    output.parsedEDID.hdrMetadata = Aquamarine::IOutput::SHDRMetadata{1000, 400, 0.1F, true};
    output.parsedEDID.chromaticityCoords =
        Aquamarine::IOutput::SChromaticityCoords{{0.6, 0.3}, {0.3, 0.6}, {0.1, 0.1}, {0.3, 0.3}};
    const auto baseline = nativeOutputIdentity(output);
    ASSERT_TRUE(baseline);
    output.enabled = !output.enabled;
    output.vrrActive = !output.vrrActive;
    output.state->setEnabled(true);
    EXPECT_EQ(baseline, nativeOutputIdentity(output));
    output.parsedEDID.hdrMetadata->supportsPQ = false;
    EXPECT_NE(baseline, nativeOutputIdentity(output));
    output.parsedEDID.hdrMetadata->supportsPQ = true;
    output.parsedEDID.hdrMetadata->desiredContentMinLuminance = 0.2F;
    EXPECT_NE(baseline, nativeOutputIdentity(output));
    output.parsedEDID.hdrMetadata->desiredContentMinLuminance = 0.1F;
    output.parsedEDID.chromaticityCoords->white.y += 0.01;
    EXPECT_NE(baseline, nativeOutputIdentity(output));
    output.parsedEDID.chromaticityCoords.reset();
    EXPECT_NE(baseline, nativeOutputIdentity(output));
}
TEST(LinuraDisplayPinnedIdentity, NonDrmBindingCannotInventARecoveryDevice)
{
    Output output;
    initialize(output);
    const auto kernel = nativeKernelDrmBinding(output);
    ASSERT_TRUE(kernel);
    EXPECT_EQ(*kernel, (std::array<std::uint32_t, 3>{}));
}

TEST(LinuraDisplayPinnedIdentity, MissingOptionalEdidIsSupportedButMalformedFactsAreNot)
{
    Output output;
    initialize(output);
    output.physicalSize = {};
    output.parsedEDID = {};
    ASSERT_TRUE(nativeOutputIdentity(output)); // Real headless outputs have no EDID.
    output.name.clear();
    EXPECT_FALSE(nativeOutputIdentity(output));
    initialize(output);
    output.description = std::string(4097, 'x');
    EXPECT_FALSE(nativeOutputIdentity(output));
    for (const char invalid : {'\0', '\n', '\x7f'}) {
        initialize(output);
        output.serial += invalid;
        EXPECT_FALSE(nativeOutputIdentity(output));
    }
    for (const auto invalid : {-1.0, 32769.0, std::numeric_limits<double>::infinity(),
                               std::numeric_limits<double>::quiet_NaN()}) {
        initialize(output);
        output.physicalSize.x = invalid;
        EXPECT_FALSE(nativeOutputIdentity(output));
    }
    initialize(output);
    output.parsedEDID.hdrMetadata = Aquamarine::IOutput::SHDRMetadata{};
    output.parsedEDID.hdrMetadata->desiredContentMinLuminance =
        std::numeric_limits<float>::quiet_NaN();
    EXPECT_FALSE(nativeOutputIdentity(output));
    output.parsedEDID.hdrMetadata.reset();
    output.parsedEDID.chromaticityCoords = Aquamarine::IOutput::SChromaticityCoords{};
    output.parsedEDID.chromaticityCoords->red.x = 1.01;
    EXPECT_FALSE(nativeOutputIdentity(output));
}
} // namespace
