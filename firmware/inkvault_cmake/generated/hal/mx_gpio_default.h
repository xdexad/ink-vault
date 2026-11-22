/**
  ******************************************************************************
  * @file           : mx_gpio_default.h
  * @brief          : Header for mx_gpio_default.c file.
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2026 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the mx_stm32c5xx_hal_drivers_license.md file
  * in the same directory as the generated code.
  * If no mx_stm32c5xx_hal_drivers_license.md file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
  */

/* Define to prevent recursive inclusion -------------------------------------*/
#ifndef MX_GPIO_DEFAULT_H
#define MX_GPIO_DEFAULT_H

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/* Includes ------------------------------------------------------------------*/
#include "stm32_hal.h"
#include "mx_def.h"

/* Exported types ------------------------------------------------------------*/
/* Exported constants --------------------------------------------------------*/
/******************************************************************************/
/* Exported defines for gpio_default in HAL layer                             */
/******************************************************************************/

/* Primary aliases for GPIO PA0 pin */
#define PA0_PORT                                        HAL_GPIOA
#define PA0_PIN                                         HAL_GPIO_PIN_0

/* Primary aliases for GPIO PA4 pin */
#define PA4_PORT                                        HAL_GPIOA
#define PA4_PIN                                         HAL_GPIO_PIN_4

/* Primary aliases for GPIO PA8 pin */
#define PA8_PORT                                        HAL_GPIOA
#define PA8_PIN                                         HAL_GPIO_PIN_8

/* Secondary aliases for GPIO PA8 pin */
#define EINK_BUSY_PORT                                  HAL_GPIOA
#define EINK_BUSY_PIN                                   HAL_GPIO_PIN_8

/* Primary aliases for GPIO PA9 pin */
#define PA9_PORT                                        HAL_GPIOA
#define PA9_PIN                                         HAL_GPIO_PIN_9
#define PA9_INIT_STATE                                  HAL_GPIO_PIN_SET
#define PA9_ACTIVE_STATE                                HAL_GPIO_PIN_SET
#define PA9_INACTIVE_STATE                              HAL_GPIO_PIN_RESET

/* Secondary aliases for GPIO PA9 pin */
#define EINK_RES_PORT                                   HAL_GPIOA
#define EINK_RES_PIN                                    HAL_GPIO_PIN_9
#define EINK_RES_INIT_STATE                             HAL_GPIO_PIN_SET
#define EINK_RES_ACTIVE_STATE                           HAL_GPIO_PIN_SET
#define EINK_RES_INACTIVE_STATE                         HAL_GPIO_PIN_RESET

/* Primary aliases for GPIO PA10 pin */
#define PA10_PORT                                       HAL_GPIOA
#define PA10_PIN                                        HAL_GPIO_PIN_10
#define PA10_INIT_STATE                                 HAL_GPIO_PIN_RESET
#define PA10_ACTIVE_STATE                               HAL_GPIO_PIN_SET
#define PA10_INACTIVE_STATE                             HAL_GPIO_PIN_RESET

/* Primary aliases for GPIO PB0 pin */
#define PB0_PORT                                        HAL_GPIOB
#define PB0_PIN                                         HAL_GPIO_PIN_0
#define PB0_INIT_STATE                                  HAL_GPIO_PIN_RESET
#define PB0_ACTIVE_STATE                                HAL_GPIO_PIN_SET
#define PB0_INACTIVE_STATE                              HAL_GPIO_PIN_RESET

/* Primary aliases for GPIO PB3(JTDO/TRACESWO) pin */
#define DBGIN_SWO_PORT                                  HAL_GPIOB
#define DBGIN_SWO_PIN                                   HAL_GPIO_PIN_3

/* Primary aliases for GPIO PB4(NJTRST) pin */
#define PB4_PORT                                        HAL_GPIOB
#define PB4_PIN                                         HAL_GPIO_PIN_4
#define PB4_INIT_STATE                                  HAL_GPIO_PIN_RESET
#define PB4_ACTIVE_STATE                                HAL_GPIO_PIN_SET
#define PB4_INACTIVE_STATE                              HAL_GPIO_PIN_RESET

/* Primary aliases for GPIO PB5 pin */
#define PB5_PORT                                        HAL_GPIOB
#define PB5_PIN                                         HAL_GPIO_PIN_5
#define PB5_INIT_STATE                                  HAL_GPIO_PIN_SET
#define PB5_ACTIVE_STATE                                HAL_GPIO_PIN_SET
#define PB5_INACTIVE_STATE                              HAL_GPIO_PIN_RESET

/* Secondary aliases for GPIO PB5 pin */
#define EINK_CS_PORT                                    HAL_GPIOB
#define EINK_CS_PIN                                     HAL_GPIO_PIN_5
#define EINK_CS_INIT_STATE                              HAL_GPIO_PIN_SET
#define EINK_CS_ACTIVE_STATE                            HAL_GPIO_PIN_SET
#define EINK_CS_INACTIVE_STATE                          HAL_GPIO_PIN_RESET

/* Primary aliases for GPIO PC6 pin */
#define PC6_PORT                                        HAL_GPIOC
#define PC6_PIN                                         HAL_GPIO_PIN_6
#define PC6_INIT_STATE                                  HAL_GPIO_PIN_RESET
#define PC6_ACTIVE_STATE                                HAL_GPIO_PIN_SET
#define PC6_INACTIVE_STATE                              HAL_GPIO_PIN_RESET

/* Secondary aliases for GPIO PC6 pin */
#define EINK_DC_PORT                                    HAL_GPIOC
#define EINK_DC_PIN                                     HAL_GPIO_PIN_6
#define EINK_DC_INIT_STATE                              HAL_GPIO_PIN_RESET
#define EINK_DC_ACTIVE_STATE                            HAL_GPIO_PIN_SET
#define EINK_DC_INACTIVE_STATE                          HAL_GPIO_PIN_RESET

/* Primary aliases for GPIO PH4 pin */
#define PH4_PORT                                        HAL_GPIOH
#define PH4_PIN                                         HAL_GPIO_PIN_4
#define PH4_INIT_STATE                                  HAL_GPIO_PIN_RESET
#define PH4_ACTIVE_STATE                                HAL_GPIO_PIN_SET
#define PH4_INACTIVE_STATE                              HAL_GPIO_PIN_RESET

/* Primary aliases for GPIO PH5 pin */
#define PH5_PORT                                        HAL_GPIOH
#define PH5_PIN                                         HAL_GPIO_PIN_5

/* Exported macros -----------------------------------------------------------*/
/* Exported variables --------------------------------------------------------*/
/* Exported functions ------------------------------------------------------- */
/******************************************************************************/
/* Exported functions for gpio_default in HAL layer                           */
/******************************************************************************/
/**
  * @brief mx_gpio_default init function
  * This function configures the hardware resources used in this example
  * @retval 0  GPIO group correctly initialized
  * @retval -1 Issue detected during GPIO group initialization
  */
system_status_t mx_gpio_default_init(void);

/**
  * @brief  De-initialize gpio_default instance.
  */
system_status_t mx_gpio_default_deinit(void);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* MX_GPIO_DEFAULT_H */
