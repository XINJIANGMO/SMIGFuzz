// SMIGFuzz reusable, parameter-bound lifecycle driver for Gazebo Jetty.
// This is a checked-in reference template, not emitted C++ from one iteration.
// lifecycle.py binds each scene/action/target and archives their replay metadata.
#include <gz/sim/TestFixture.hh>
#include <gz/sim/Util.hh>
#include <gz/transport/Node.hh>
#include <gz/msgs/entity.pb.h>
#include <gz/msgs/boolean.pb.h>
#include <gz/msgs/twist.pb.h>
#include <chrono>
#include <thread>
#include <iostream>
#include <string>
#include <stdexcept>

int main(int argc, char **argv)
{
  // scene, mode, scoped target, warmup steps, observation steps
  if (argc != 6) return 126;
  try
  {
    const std::string mode = argv[2], target = argv[3];
    const auto warmup = std::stoull(argv[4]), observation = std::stoull(argv[5]);
    if (!warmup || !observation) return 126;
    if (mode != "initial" && mode != "remove" && mode != "reset" && mode != "reset_remove" && mode != "service_remove" && mode != "publish_twist") return 126;
    gz::sim::TestFixture fixture(argv[1]);
    gz::sim::Entity bound = gz::sim::kNullEntity;
    uint64_t updates = 0;
    bool removed = false, resetObserved = false;
    fixture.OnPostUpdate([&](const gz::sim::UpdateInfo &,
                            const gz::sim::EntityComponentManager &ecm)
    {
      ++updates;
      if (bound == gz::sim::kNullEntity && !target.empty() && mode != "publish_twist")
      {
        auto matches = gz::sim::entitiesFromScopedName(target, ecm);
        if (matches.size() == 1) bound = *matches.begin();
      }
      if (bound != gz::sim::kNullEntity) removed = !ecm.HasEntity(bound);
    }).OnReset([&](const gz::sim::UpdateInfo &, gz::sim::EntityComponentManager &)
    { resetObserved = true; }).Finalize();
    auto server = fixture.Server();
    if (!server->Run(true, warmup, false) || updates < warmup) return 2;
    std::cout << "SMIGFUZZ_WARMUP_REACHED" << std::endl;
    if (mode == "initial")
    {
      std::cout << "SMIGFUZZ_OBSERVATION_REACHED" << std::endl;
      return 0;
    }
    if (mode == "reset" || mode == "reset_remove")
    {
      bound = gz::sim::kNullEntity;
      server->ResetAll();
      const auto before = updates;
      if (!server->Run(true, 1, false) || updates <= before || !resetObserved) return 2;
      std::cout << "SMIGFUZZ_ACTION reset accepted" << std::endl;
    }
    if (mode == "service_remove")
    {
      if (bound == gz::sim::kNullEntity) return 2;
      gz::transport::Node node;
      gz::msgs::Entity request;
      request.set_id(bound);
      request.set_type(gz::msgs::Entity::MODEL);
      gz::msgs::Boolean reply;
      bool result = false;
      const auto endpoint = "/world/" + target.substr(0, target.find("::")) + "/remove";
      const bool responded = node.Request(endpoint, request, 1000, reply, result);
      const bool accepted = responded && result && reply.data();
      std::cout << "SMIGFUZZ_ACTION service_remove " << (accepted ? "accepted" : "rejected") << std::endl;
      if (!accepted) return 2;
    }
    gz::transport::Node publisherNode;
    auto publisher = mode == "publish_twist" ? publisherNode.Advertise<gz::msgs::Twist>(target) : gz::transport::Node::Publisher{};
    if (mode == "publish_twist")
    {
      for (int i = 0; i < 100 && !publisher.HasConnections(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      gz::msgs::Twist message;
      message.mutable_linear()->set_x(1.0);
      const bool accepted = publisher && publisher.HasConnections() && publisher.Publish(message);
      std::cout << "SMIGFUZZ_ACTION publish_twist " << (accepted ? "accepted" : "rejected") << std::endl;
      if (!accepted) return 2;
      // Keep the publisher alive through subsequent simulation updates.
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (mode == "remove" || mode == "reset_remove")
    {
      if (bound == gz::sim::kNullEntity || !server->RequestRemoveEntity(bound, true))
      {
        std::cout << "SMIGFUZZ_ACTION remove rejected" << std::endl;
        return 2;
      }
      std::cout << "SMIGFUZZ_ACTION remove accepted" << std::endl;
    }
    const auto before = updates;
    if (!server->Run(true, observation, false) || updates < before + observation) return 2;
    if ((mode == "remove" || mode == "reset_remove" || mode == "service_remove") && !removed) return 2;
    std::cout << "SMIGFUZZ_OBSERVATION_REACHED" << std::endl;
    return 0;
  }
  catch (const std::exception &error)
  {
    // Ordinary loader/setup rejection; crashes remain handled by process oracle.
    std::cerr << "SMIGFUZZ_SETUP_REJECTION: " << error.what() << std::endl;
    return 2;
  }
}
