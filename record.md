### 下游插件在不同模式编译下的健壮性问题
#### 为生态链的健壮性和稳定性做贡献
问题出现性原因：
1. 上游仓库的assert语句在coverage模式下会被屏蔽，如果下游插件未对其做合理性校验，就会导致进程崩溃

想法：
1. 要想解决下游插件未校验导致崩溃问题，需要了解以下问题
   1. 上游仓库的assert语句的位置及其含义
   2. 如何在下游触发崩溃
   3. 将assert语句的校验逻辑转换为下游插件的校验逻辑，予以修复

具体实现过程参考：
1. assert语句扫描及上下文提取
2. 大模型——利用assert语句及上下文语义去做下游的触发逻辑转换

具体来说，举个例子：
上游： dart库   下游：gazebo gz-physics dartsim 插件

dart库 assersion:
```c++
template <class ConfigSpaceT>
void GenericJoint<ConfigSpaceT>::setDampingCoefficient(size_t index, double d)
{
  if (index >= getNumDofs()) {
    GenericJoint_REPORT_OUT_OF_RANGE(setDampingCoefficient, index);
    return;
  }

  assert(d >= 0.0);  // damping值需为非负，否则会触发assert

  GenericJoint_SET_IF_DIFFERENT(mDampingCoefficients[index], d);
}
```
在gazebo gz-physics dartsim 插件中，源码未做校验，coverage模式下会保留assert语句
故而在sdf文件中设置damping为负值导致整个gazebo进程崩溃
修复前：
```c++
if (sdfAxis)
  {
    properties.mAxis = ConvertJointAxis(sdfAxis, _modelInfo, _T_joint);
    CopyStandardJointAxisProperties(0, properties, sdfAxis);
  }
```
修复后：
```c++
if (sdfAxis)
  {
    properties.mAxis = ConvertJointAxis(sdfAxis, _modelInfo, _T_joint);
    CopyStandardJointAxisProperties(0, properties, sdfAxis);
    // Check for negative damping
    if (properties.mDampingCoefficients[0] < 0.0)
    {
      gzerr << "Detected negative damping coefficient ("
            << properties.mDampingCoefficients[0]
            << ") for joint [" << _sdfJoint.Name()
            << "]. Damping must be non-negative. "
            << "Setting damping to zero." << std::endl;
      properties.mDampingCoefficients[0] = 0.0;
    }
  }
```
3. 转换后，验证是否发现了崩溃，如果发生了，则记录下来。


### ERB_fuzz

ERB template : 强大的模版处理器，可以通过表达式生成不同的场景，用于gazebo的场景输入fuzzing
基本流程：select seeds -> LLM mutaion -> erb -> sdf -> run and record crashes
优势：
1. 可以便捷的生成种子的各自变体（种子 : 互联网上现存的场景文件 变体 ： 不同模型 不同数据）
2. 可以覆盖绝大多数常用场景
3. 利用大模型的语义针对性生成各种触发边界条件的场景文件
劣势：
1. 没有动态执行命令的操作，对于后续操作没有检测

seeds : 477 个
round1: 1 new crash cov_line: 71342 
round2: 2 new crash cov_line: 67773

这个3个新崩溃都是上下游生态的健壮性和稳定性问题，也就是举的例子。

### 向日葵远控软件不适用于gdm,需切换到lightdm，要想重新切换到gdm

``` sudo dpkg-reconfigure gdm``

### 实验评估

#### 与前面工作的相继性分析

1. 主实验使用的组件交互分析+覆盖缺口提取的方法是以测试用例为基础，可以这样解释
   1. 对于一些简单的组件，即耦合性弱的组件，只做缺口提取后的增强即可
   2. 对于复杂的组件，即耦合性强的组件，需要集成测试，而集成测试需要启动场景，场景也是一个变量
      1. 对于场景变量，我们用erb_fuzz扩充场景库，覆盖更多场景

2. Gzfuzz的操作算子操作的内容有两种来源
   1. 随机Protobuf
   2. 已有seeds的部分内容

3. Gzfuzz的局限性
   1. 随机Protobuf，很难触发边界值引发崩溃（DBL_MAX , NaN  , Inf）
   2. 已有seeds的内容的重复利用不利于探索更广泛的代码空间

4. erb_fuzz主要针对的是上游仓库的断言在下游仓库中的使用中出现失败而导致崩溃的问题
   1. 聚焦于边界值场景的探索，更能生成不合理但合法的极端场景
   2. 通过大模型的上下文学习，实现由上游仓库的断言输入到输出下游使用场景崩溃场景，为上游仓库的稳定性提供保障。
   3. 可融入ReasonFuzz